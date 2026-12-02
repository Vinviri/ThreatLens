"""Detection: match events against rules and turn the matches into findings with evidence.

Two layers:

- ``match_event`` answers "does this event match this rule, and through which
  conditions?" for one event and one rule.
- ``detect`` runs every rule over all events and groups the matches per
  (source IP, rule, target). Each group is cut into deduplication windows (normal rules)
  or threshold bursts (rules with ``aggregation``, such as SSH brute force), and every
  window becomes one ``Finding`` that carries its raw log lines as evidence.

The detector never computes risk scores or alert status; the risk engine does that.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from engine.config import DedupConfig
from engine.models import (
    Aggregation,
    DetectionRule,
    EvidenceItem,
    Finding,
    MatchCondition,
    Matcher,
    MatchOperator,
    NormalizedEvent,
    RuleSet,
    format_utc,
    sha256_hex,
)

_FINDING_ID_PREFIX = "fnd-"
_FINDING_ID_HEX_LENGTH = 16

_Match = tuple[NormalizedEvent, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """All findings (sorted by detection time) and the IDs of events used as evidence."""

    findings: tuple[Finding, ...]
    matched_event_ids: tuple[str, ...]


@dataclass(slots=True)
class _Window:
    """Matches that will become one finding."""

    detected_at: datetime
    matches: list[_Match] = field(default_factory=list)
    threshold_count: int | None = None          # aggregated rules: events counted at the trigger
    threshold_span_seconds: float | None = None  # aggregated rules: time spanned by those events


# --------------------------------------------------------------------------- matching


def match_event(rule: DetectionRule, event: NormalizedEvent) -> tuple[str, ...]:
    """Return the conditions through which ``event`` matches ``rule``, or ``()`` for no match.

    Each condition is a readable string such as ``"user_agent contains 'nikto'"``.
    With ``condition: any`` every matching matcher is reported; with ``all`` every
    matcher must match.
    """
    if event.log_source != rule.log_source:
        return ()
    matched: list[str] = []
    for matcher in rule.matchers:
        condition = _match_matcher(matcher, event)
        if condition is not None:
            matched.append(condition)
        elif rule.condition is MatchCondition.ALL:
            return ()
    return tuple(matched)


def _match_matcher(matcher: Matcher, event: NormalizedEvent) -> str | None:
    """Return the condition string for the first value that matches, or ``None``."""
    raw_value = getattr(event, matcher.field)
    if raw_value is None:
        return None
    value = str(raw_value)  # status_code 404 -> "404"; enums -> their value

    if matcher.operator is MatchOperator.REGEX:
        for pattern in matcher.patterns:
            if pattern.search(value):
                return f"{matcher.field} regex '{pattern.pattern}'"
        return None

    subject = value if matcher.case_sensitive else value.casefold()
    for expected in matcher.values:
        needle = expected if matcher.case_sensitive else expected.casefold()
        if _compare(matcher.operator, subject, needle):
            return f"{matcher.field} {matcher.operator.value} '{expected}'"
    return None


def _compare(operator: MatchOperator, subject: str, needle: str) -> bool:
    if operator is MatchOperator.EQUALS:
        return subject == needle
    if operator is MatchOperator.CONTAINS:
        return needle in subject
    if operator is MatchOperator.STARTSWITH:
        return subject.startswith(needle)
    if operator is MatchOperator.ENDSWITH:
        return subject.endswith(needle)
    raise ValueError(f"unsupported operator {operator!r}")  # pragma: no cover - REGEX handled by caller


# --------------------------------------------------------------------------- detection


def detect(events: Sequence[NormalizedEvent], ruleset: RuleSet, dedup: DedupConfig) -> DetectionResult:
    """Run every rule over ``events`` and return findings with evidence.

    Events are processed in (timestamp, event_id) order, so the result does not depend
    on input order. ``matched_event_ids`` lists every event that is evidence in at least
    one finding.
    """
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    findings: list[Finding] = []

    for rule in ruleset.rules:
        groups: dict[tuple[str, str], list[_Match]] = {}
        for event in ordered:
            conditions = match_event(rule, event)
            if conditions:
                groups.setdefault((event.source_ip, event.target), []).append((event, conditions))

        for (source_ip, target), matches in groups.items():
            if rule.aggregation is None:
                windows = _dedup_windows(matches, dedup.window_seconds)
            else:
                windows = _threshold_windows(matches, rule.aggregation, dedup.window_seconds)
            findings.extend(
                _build_finding(rule, window, source_ip, target, dedup.window_seconds) for window in windows
            )

    findings.sort(key=lambda finding: (finding.timestamp, finding.finding_id))
    matched_ids = sorted({event_id for finding in findings for event_id in finding.event_ids})
    return DetectionResult(findings=tuple(findings), matched_event_ids=tuple(matched_ids))


def _dedup_windows(matches: list[_Match], window_seconds: int) -> list[_Window]:
    """Cut time-ordered matches into windows: an event joins while ``t - t_open < window_seconds``."""
    windows: list[_Window] = []
    current: _Window | None = None
    for event, conditions in matches:
        if current is None or _seconds_between(current.detected_at, event.timestamp) >= window_seconds:
            current = _Window(detected_at=event.timestamp)
            windows.append(current)
        current.matches.append((event, conditions))
    return windows


def _threshold_windows(matches: list[_Match], aggregation: Aggregation, window_seconds: int) -> list[_Window]:
    """Find threshold bursts: ``count`` non-duplicate events within ``timeframe_seconds`` (inclusive).

    When a burst is found, a finding opens at the threshold-crossing event with the
    sliding window as evidence. Later matches within ``window_seconds`` of that moment
    join the finding. The first match after it closes the finding, and counting starts
    again from scratch.
    """
    windows: list[_Window] = []
    sliding: deque[_Match] = deque()
    counted = 0
    open_window: _Window | None = None

    for event, conditions in matches:
        if open_window is not None:
            if _seconds_between(open_window.detected_at, event.timestamp) < window_seconds:
                open_window.matches.append((event, conditions))
                continue
            open_window = None
            sliding.clear()
            counted = 0

        sliding.append((event, conditions))
        if event.duplicate_of is None:
            counted += 1
        while _seconds_between(sliding[0][0].timestamp, event.timestamp) > aggregation.timeframe_seconds:
            dropped, _ = sliding.popleft()
            if dropped.duplicate_of is None:
                counted -= 1

        if event.duplicate_of is None and counted >= aggregation.count:
            first_counted = next(e for e, _ in sliding if e.duplicate_of is None)
            open_window = _Window(
                detected_at=event.timestamp,
                matches=list(sliding),
                threshold_count=counted,
                threshold_span_seconds=_seconds_between(first_counted.timestamp, event.timestamp),
            )
            windows.append(open_window)
    return windows


def _build_finding(rule: DetectionRule, window: _Window, source_ip: str, target: str, window_seconds: int) -> Finding:
    events = [event for event, _ in window.matches]
    conditions = tuple(sorted({condition for _, found in window.matches for condition in found}))
    first = events[0]
    id_input = "\x1f".join((rule.rule_id, source_ip, target, first.event_id))
    return Finding(
        finding_id=_FINDING_ID_PREFIX + sha256_hex(id_input.encode("utf-8"))[:_FINDING_ID_HEX_LENGTH],
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        risk_points=rule.risk_points,
        source_ip=source_ip,
        target=target,
        log_source=rule.log_source,
        mitre_tactic=rule.mitre_tactic,
        mitre_technique=rule.mitre_technique,
        mitre_note=rule.mitre_note,
        attack_stage=rule.attack_stage,
        timestamp=window.detected_at,
        first_seen=first.timestamp,
        last_seen=events[-1].timestamp,
        event_ids=tuple(event.event_id for event in events),
        evidence=tuple(
            EvidenceItem(
                event_id=event.event_id, timestamp=event.timestamp, source_file=event.source_file,
                line_number=event.line_number, raw_log=event.raw_log, raw_sha256=event.raw_sha256,
                duplicate_of=event.duplicate_of,
            )
            for event in events
        ),
        payload_signatures=_payload_signatures(rule, events),
        matched_conditions=conditions,
        detection_reason=_detection_reason(rule, window, source_ip, events, conditions, window_seconds),
        matched_rule_yaml=rule.source_text,
        rule_sha256=rule.source_sha256,
    )


def _payload_signatures(rule: DetectionRule, events: list[NormalizedEvent]) -> tuple[str, ...]:
    """Distinct payload signatures of the evidence, for rules marked ``payload_evidence`` only.

    A reconnaissance hit on ``/admin?lang=en`` says nothing about the payload, so its
    query must not become correlation evidence (decision D9). Events keep their own
    signature either way.
    """
    if not rule.payload_evidence:
        return ()
    return tuple(sorted({event.payload_signature for event in events if event.payload_signature}))


def _detection_reason(
    rule: DetectionRule, window: _Window, source_ip: str, events: list[NormalizedEvent],
    conditions: tuple[str, ...], window_seconds: int,
) -> str:
    """A one-paragraph explanation of why this finding exists."""
    matched = "; ".join(conditions)
    total = len(events)
    if rule.aggregation is None:
        return (
            f"{_count(total, 'event')} from {source_ip} matched {rule.rule_id} ({matched}) "
            f"within one {window_seconds} s deduplication window starting {format_utc(window.detected_at)}."
        )
    duplicates = sum(1 for event in events if event.duplicate_of is not None)
    reason = (
        f"{_count(window.threshold_count or 0, 'event')} matching {rule.rule_id} ({matched}) from {source_ip} "
        f"within {window.threshold_span_seconds:g} s reached the threshold of {rule.aggregation.count} "
        f"in {rule.aggregation.timeframe_seconds} s at {format_utc(window.detected_at)}. "
        f"{_count(total, 'event')} attached as evidence in the {window_seconds} s deduplication window"
    )
    if duplicates:
        verb = "was" if duplicates == 1 else "were"
        reason += f", including {_count(duplicates, 'duplicate line')} that {verb} not counted"
    return reason + "."


def _seconds_between(earlier: datetime, later: datetime) -> float:
    return (later - earlier).total_seconds()



def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"

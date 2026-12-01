"""Risk scoring, alert decisions and actor records.

Scoring follows the "deduplicated and capped accumulation" model:

1. Deduplication already happened in the detector: repeats of the same rule by the
   same IP within one window form a single finding.
2. Cap: each (source IP, rule) pair scores for at most ``dedup.max_windows_per_rule``
   findings, counted in chronological order. Later findings stay as evidence with a
   contribution of 0.
3. An actor's risk score is the sum of its findings' contributions. Different rules
   always add separately.

A finding becomes an ALERT when its rule's severity is in ``risk.alert_severities``, or
when its actor's score reaches ``risk.alert_escalation_score``. The score ranks actors
for an analyst; it is not a probability that anything was compromised.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Sequence

from engine.config import DedupConfig, RiskConfig
from engine.models import (
    Actor,
    EventType,
    Finding,
    LogSource,
    NormalizedEvent,
    RiskLevel,
    ScoreItem,
    Status,
    TimelineEntry,
    TimelineEntryType,
)

ALERT_REASON_SEVERITY = "severity"
ALERT_REASON_ACTOR_RISK = "actor_risk"

# At equal timestamps an event sorts before a finding, so a finding never appears
# on a timeline (or in replay) before the event that triggered it.
_ENTRY_ORDER = {TimelineEntryType.EVENT: 0, TimelineEntryType.FINDING: 1}


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Findings with risk fields filled in (in detection order) and all actors (riskiest first)."""

    findings: tuple[Finding, ...]
    actors: tuple[Actor, ...]


def classify_risk(score: int, levels: tuple[tuple[RiskLevel, int], ...]) -> RiskLevel:
    """Return the highest level whose minimum score is at most ``score``.

    ``levels`` is sorted by minimum score and starts at 0 (guaranteed by the config loader).
    """
    level = levels[0][0]
    for candidate, minimum in levels:
        if score >= minimum:
            level = candidate
    return level


def assess_risk(
    events: Sequence[NormalizedEvent], findings: Sequence[Finding], risk: RiskConfig, dedup: DedupConfig,
) -> RiskAssessment:
    """Score findings and actors, decide alerts, and build one Actor per source IP."""
    ordered = sorted(findings, key=lambda finding: (finding.timestamp, finding.finding_id))
    contributions = _score_contributions(ordered, dedup.max_windows_per_rule)

    actor_scores: dict[str, int] = {}
    for finding in ordered:
        actor_scores[finding.source_ip] = actor_scores.get(finding.source_ip, 0) + contributions[finding.finding_id]

    assessed = tuple(
        _with_risk_fields(finding, contributions[finding.finding_id], actor_scores[finding.source_ip], risk)
        for finding in ordered
    )
    return RiskAssessment(findings=assessed, actors=_build_actors(events, assessed, actor_scores, risk))


def _score_contributions(ordered: list[Finding], max_windows_per_rule: int) -> dict[str, int]:
    """Give each finding its rule's points, until its (IP, rule) pair has used up the cap."""
    used: dict[tuple[str, str], int] = {}
    contributions: dict[str, int] = {}
    for finding in ordered:
        key = (finding.source_ip, finding.rule_id)
        used[key] = used.get(key, 0) + 1
        contributions[finding.finding_id] = finding.risk_points if used[key] <= max_windows_per_rule else 0
    return contributions


def _with_risk_fields(finding: Finding, contribution: int, actor_score: int, risk: RiskConfig) -> Finding:
    if finding.severity in risk.alert_severities:
        status, reason = Status.ALERT, ALERT_REASON_SEVERITY
    elif actor_score >= risk.alert_escalation_score:
        status, reason = Status.ALERT, ALERT_REASON_ACTOR_RISK
    else:
        status, reason = Status.OBSERVED, None
    return replace(finding, score_contribution=contribution, status=status, alert_reason=reason)


# --------------------------------------------------------------------------- actors


def _build_actors(
    events: Sequence[NormalizedEvent], findings: tuple[Finding, ...], actor_scores: dict[str, int], risk: RiskConfig,
) -> tuple[Actor, ...]:
    events_by_ip: dict[str, list[NormalizedEvent]] = {}
    for event in sorted(events, key=lambda event: (event.timestamp, event.event_id)):
        events_by_ip.setdefault(event.source_ip, []).append(event)
    findings_by_ip: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_ip.setdefault(finding.source_ip, []).append(finding)

    actors = [
        _build_actor(ip, events_by_ip.get(ip, []), findings_by_ip.get(ip, []), actor_scores.get(ip, 0), risk)
        for ip in events_by_ip.keys() | findings_by_ip.keys()
    ]
    actors.sort(key=lambda actor: (-actor.risk_score, _ip_sort_key(actor.source_ip)))
    return tuple(actors)


def _build_actor(
    ip: str, events: list[NormalizedEvent], findings: list[Finding], score: int, risk: RiskConfig,
) -> Actor:
    moments: list[datetime] = [event.timestamp for event in events]
    moments += [moment for finding in findings for moment in (finding.first_seen, finding.last_seen)]
    targets = {event.target for event in events} | {finding.target for finding in findings}
    is_alert = any(finding.status is Status.ALERT for finding in findings)
    return Actor(
        source_ip=ip,
        risk_score=score,
        risk_level=classify_risk(score, risk.levels),
        status=Status.ALERT if is_alert else Status.OBSERVED,
        finding_ids=tuple(finding.finding_id for finding in findings),
        event_ids=tuple(event.event_id for event in events),
        campaign_ids=(),
        timeline=_timeline(events, findings),
        first_seen=min(moments),
        last_seen=max(moments),
        targets=tuple(sorted(targets)),
        score_breakdown=_score_breakdown(findings),
    )


def _score_breakdown(findings: list[Finding]) -> tuple[ScoreItem, ...]:
    by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    items = []
    for rule_id in sorted(by_rule):
        rule_findings = by_rule[rule_id]
        counted = sum(1 for finding in rule_findings if finding.score_contribution)
        items.append(ScoreItem(
            rule_id=rule_id,
            risk_points=rule_findings[0].risk_points,
            counted_findings=counted,
            capped_findings=len(rule_findings) - counted,
            subtotal=sum(finding.score_contribution or 0 for finding in rule_findings),
        ))
    return tuple(items)


def _timeline(events: list[NormalizedEvent], findings: list[Finding]) -> tuple[TimelineEntry, ...]:
    entries = [
        TimelineEntry(event.timestamp, TimelineEntryType.EVENT, event.event_id, event.source_ip, event.target,
                      _event_summary(event))
        for event in events
    ]
    entries += [
        TimelineEntry(finding.timestamp, TimelineEntryType.FINDING, finding.finding_id, finding.source_ip,
                      finding.target, _finding_summary(finding))
        for finding in findings
    ]
    entries.sort(key=lambda entry: (entry.timestamp, _ENTRY_ORDER[entry.entry_type], entry.ref_id))
    return tuple(entries)


def _event_summary(event: NormalizedEvent) -> str:
    if event.log_source is LogSource.NGINX:
        target = event.path if event.query is None else f"{event.path}?{event.query}"
        return f"{event.method} {target} -> {event.status_code}"
    if event.event_type in (EventType.AUTH_FAILURE, EventType.AUTH_SUCCESS, EventType.AUTH_INVALID_USER):
        return f"{event.event_type.value} for user {event.username}"
    return event.event_type.value  # pragma: no cover - every event type is handled above


def _finding_summary(finding: Finding) -> str:
    status = finding.status.value if finding.status is not None else "UNSCORED"
    return f"{finding.rule_id} {finding.title} ({finding.severity.value}, {status})"


def _ip_sort_key(ip: str) -> tuple[int, int]:
    """Sort IPs numerically, IPv4 before IPv6."""
    address = ipaddress.ip_address(ip)
    return address.version, int(address)

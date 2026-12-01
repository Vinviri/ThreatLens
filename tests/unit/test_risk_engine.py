"""Unit tests for engine.risk_engine: capped scoring, levels, alerts and actor records."""

import random

import pytest
from factories import at, auth_event, http_event, make_finding

from engine.config import load_config
from engine.models import RiskLevel, ScoreItem, Severity, Status, TimelineEntryType
from engine.risk_engine import assess_risk, classify_risk

CONFIG = load_config()
RISK, DEDUP = CONFIG.risk, CONFIG.dedup


def _assess(events, findings):
    return assess_risk(events, findings, RISK, DEDUP)


def _actor(result, ip):
    return next(actor for actor in result.actors if actor.source_ip == ip)


def _recon(seconds, ip="192.0.2.10"):
    return make_finding("TL-001", ip=ip, seconds=seconds, severity=Severity.LOW, risk_points=5)


def _agent(seconds, ip="192.0.2.10"):
    return make_finding("TL-004", ip=ip, seconds=seconds, severity=Severity.MEDIUM, risk_points=10, attack_stage=None)


# --------------------------------------------------------------------------- levels


@pytest.mark.parametrize(("score", "level"), [
    (0, RiskLevel.LOW), (19, RiskLevel.LOW), (20, RiskLevel.MEDIUM), (39, RiskLevel.MEDIUM),
    (40, RiskLevel.HIGH), (59, RiskLevel.HIGH), (60, RiskLevel.CRITICAL), (500, RiskLevel.CRITICAL),
])
def test_level_boundaries(score, level):
    assert classify_risk(score, RISK.levels) is level


# --------------------------------------------------------------------------- scoring


def test_brief_example_single_recon_finding_scores_five():
    finding = make_finding("TL-001", events=[http_event(seconds=i * 12, path="/admin") for i in range(20)])
    result = _assess([], [finding])
    actor = _actor(result, "192.0.2.10")
    assert actor.risk_score == 5
    assert result.findings[0].score_contribution == 5


def test_design_worked_example():
    findings = [_recon(0), _recon(1800), _agent(0), _agent(1800)]
    result = _assess([], findings)
    actor = _actor(result, "192.0.2.10")
    assert actor.risk_score == 30
    assert actor.risk_level is RiskLevel.MEDIUM
    assert actor.status is Status.OBSERVED
    assert all(f.status is Status.OBSERVED and f.alert_reason is None for f in result.findings)


def test_cap_limits_windows_per_rule():
    findings = [_recon(i * 600) for i in range(5)]
    result = _assess([], findings)
    assert [f.score_contribution for f in result.findings] == [5, 5, 5, 0, 0]
    actor = _actor(result, "192.0.2.10")
    assert actor.risk_score == 15
    assert actor.score_breakdown == (
        ScoreItem(rule_id="TL-001", risk_points=5, counted_findings=3, capped_findings=2, subtotal=15),
    )
    assert len(actor.finding_ids) == 5  # capped findings are still recorded


def test_cap_counts_in_chronological_order_regardless_of_input_order():
    findings = [_recon(i * 600) for i in range(5)]
    result = _assess([], list(reversed(findings)))
    contributions = {f.finding_id: f.score_contribution for f in result.findings}
    assert [contributions[f.finding_id] for f in findings] == [5, 5, 5, 0, 0]


def test_different_rules_add_separately():
    findings = [_recon(0), _agent(0), make_finding("TL-003", seconds=10, severity=Severity.HIGH, risk_points=30)]
    actor = _actor(_assess([], findings), "192.0.2.10")
    assert actor.risk_score == 45
    assert actor.risk_level is RiskLevel.HIGH
    assert [item.rule_id for item in actor.score_breakdown] == ["TL-001", "TL-003", "TL-004"]


def test_scores_are_per_actor():
    result = _assess([], [_recon(0, ip="192.0.2.10"), _agent(0, ip="198.51.100.7")])
    assert (_actor(result, "192.0.2.10").risk_score, _actor(result, "198.51.100.7").risk_score) == (5, 10)


# --------------------------------------------------------------------------- alerts


def test_high_severity_is_alert_regardless_of_score():
    finding = make_finding("TL-002", seconds=0, severity=Severity.HIGH, risk_points=15)
    result = _assess([], [finding, _recon(5)])
    by_rule = {f.rule_id: f for f in result.findings}
    actor = _actor(result, "192.0.2.10")
    assert actor.risk_score == 20
    assert (by_rule["TL-002"].status, by_rule["TL-002"].alert_reason) == (Status.ALERT, "severity")
    assert (by_rule["TL-001"].status, by_rule["TL-001"].alert_reason) == (Status.OBSERVED, None)
    assert actor.status is Status.ALERT


def test_critical_actor_escalates_all_findings():
    findings = [_recon(i * 600) for i in range(3)] + [_agent(i * 600) for i in range(3)]
    findings.append(make_finding("TL-002", seconds=100, severity=Severity.HIGH, risk_points=15))
    result = _assess([], findings)
    actor = _actor(result, "192.0.2.10")
    assert actor.risk_score == 60
    assert actor.risk_level is RiskLevel.CRITICAL
    reasons = sorted((f.rule_id, f.alert_reason) for f in result.findings)
    assert reasons == [("TL-001", "actor_risk")] * 3 + [("TL-002", "severity")] + [("TL-004", "actor_risk")] * 3
    assert all(f.status is Status.ALERT for f in result.findings)


def test_escalation_boundary():
    at_threshold = _assess([], [make_finding("TL-901", seconds=0, risk_points=60)])
    below = _assess([], [make_finding("TL-901", seconds=0, risk_points=59)])
    assert (at_threshold.findings[0].status, at_threshold.findings[0].alert_reason) == (Status.ALERT, "actor_risk")
    assert (below.findings[0].status, below.findings[0].alert_reason) == (Status.OBSERVED, None)
    assert _actor(below, "192.0.2.10").risk_level is RiskLevel.HIGH


# --------------------------------------------------------------------------- actors


def test_actor_without_findings_is_observed_with_zero_score():
    events = [http_event(seconds=0, ip="203.0.113.9"), http_event(seconds=60, ip="203.0.113.9", path="/about")]
    actor = _actor(_assess(events, []), "203.0.113.9")
    assert (actor.risk_score, actor.risk_level, actor.status) == (0, RiskLevel.LOW, Status.OBSERVED)
    assert actor.finding_ids == ()
    assert actor.event_ids == tuple(e.event_id for e in events)
    assert actor.campaign_ids == ()
    assert actor.score_breakdown == ()
    assert [entry.entry_type for entry in actor.timeline] == [TimelineEntryType.EVENT] * 2


def test_actor_fields_cover_events_and_findings():
    events = [http_event(seconds=10, path="/admin"), auth_event(seconds=5, target="web-server-02")]
    finding = make_finding("TL-001", seconds=10, events=[events[0]])
    actor = _actor(_assess(events, [finding]), "192.0.2.10")
    assert actor.finding_ids == (finding.finding_id,)
    assert actor.event_ids == (events[1].event_id, events[0].event_id)  # chronological
    assert (actor.first_seen, actor.last_seen) == (at(5), at(10))
    assert actor.targets == ("web-server-01", "web-server-02")


def test_actor_ordering():
    findings = [_recon(0, ip="192.0.2.10"), _recon(0, ip="192.0.2.9"), _agent(0, ip="198.51.100.7")]
    events = [http_event(ip="203.0.113.1")]
    order = [actor.source_ip for actor in _assess(events, findings).actors]
    assert order == ["198.51.100.7", "192.0.2.9", "192.0.2.10", "203.0.113.1"]


def test_timeline_orders_event_before_finding():
    trigger = http_event(seconds=40, path="/admin")
    earlier = http_event(seconds=0, path="/")
    finding = make_finding("TL-001", seconds=40, events=[trigger])
    actor = _actor(_assess([trigger, earlier], [finding]), "192.0.2.10")
    entries = [(entry.timestamp, entry.entry_type, entry.ref_id) for entry in actor.timeline]
    assert entries == [
        (at(0), TimelineEntryType.EVENT, earlier.event_id),
        (at(40), TimelineEntryType.EVENT, trigger.event_id),
        (at(40), TimelineEntryType.FINDING, finding.finding_id),
    ]


def test_timeline_summaries():
    http = http_event(seconds=0, path="/search", query="q=1", status=404)
    auth = auth_event(seconds=1, username="admin")
    finding = make_finding("TL-001", seconds=2, events=[http])
    actor = _actor(_assess([http, auth], [finding]), "192.0.2.10")
    assert [entry.summary for entry in actor.timeline] == [
        "GET /search?q=1 -> 404",
        "auth_failure for user admin",
        "TL-001 Test rule TL-001 (LOW, OBSERVED)",
    ]
    assert all(entry.source_ip == "192.0.2.10" for entry in actor.timeline)


def test_findings_returned_in_detection_order_with_risk_fields():
    findings = [_agent(100), _recon(0)]
    result = _assess([], findings)
    assert [f.timestamp for f in result.findings] == [at(0), at(100)]
    assert all(f.score_contribution is not None and f.status is not None for f in result.findings)


def test_input_order_does_not_matter():
    events = [http_event(seconds=i, ip=ip) for i in range(10) for ip in ("192.0.2.10", "198.51.100.7")]
    findings = [_recon(i * 600) for i in range(4)] + [_agent(30, ip="198.51.100.7")]
    expected = _assess(events, findings)
    rng = random.Random(7)
    shuffled_events, shuffled_findings = events[:], findings[:]
    rng.shuffle(shuffled_events)
    rng.shuffle(shuffled_findings)
    assert _assess(shuffled_events, shuffled_findings) == expected

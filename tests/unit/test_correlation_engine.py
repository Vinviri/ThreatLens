"""Unit tests for engine.correlation_engine: actor-pair edges, campaigns and confidence."""

import random
import re

from factories import at, auth_event, http_event, make_finding

from engine.config import load_config
from engine.correlation_engine import correlate
from engine.detector import detect
from engine.models import ConfidenceLevel
from engine.models import CorrelationEvidenceType as Ev
from engine.risk_engine import assess_risk
from engine.rule_loader import DEFAULT_RULES_DIR, load_rules

CONFIG = load_config()
A, B, C, D = "192.0.2.10", "198.51.100.7", "203.0.113.5", "203.0.113.77"


def _f(rule_id, ip, start, end, stage, target="web-server-01", payload=()):
    return make_finding(rule_id, ip=ip, seconds=start, duration=end - start, attack_stage=stage,
                        target=target, payload_signatures=payload)


def _correlate(findings):
    risk = assess_risk([], findings, CONFIG.risk, CONFIG.dedup)
    return correlate(risk.findings, risk.actors, CONFIG.correlation)


def _edge(result, ip_a, ip_b):
    return next(edge for edge in result.edges if (edge.ip_a, edge.ip_b) == (ip_a, ip_b))


def _scenario_3():
    recon = _f("TL-001", A, 0, 60, "reconnaissance", payload=("sigX",))
    brute = _f("TL-002", B, 120, 200, "initial_access")
    sqli = _f("TL-003", C, 300, 360, "exploitation", payload=("sigX",))
    return recon, brute, sqli


# --------------------------------------------------------------------------- the design's Scenario 3 example


def test_scenario_3_forms_one_strong_campaign():
    recon, brute, sqli = _scenario_3()
    result = _correlate([recon, brute, sqli])
    assert len(result.campaigns) == 1
    campaign = result.campaigns[0]
    assert campaign.actor_ips == (A, B, C)
    assert campaign.target == "web-server-01"
    assert (campaign.confidence_score, campaign.confidence_level) == (70, ConfidenceLevel.STRONG)
    assert campaign.finding_ids == (recon.finding_id, brute.finding_id, sqli.finding_id)
    assert [(e.ip_a, e.ip_b, e.score) for e in campaign.edges] == [(A, B, 70), (A, C, 100), (B, C, 70)]
    assert [(e.ip_a, e.ip_b) for e in campaign.spanning_edges] == [(A, B), (A, C)]
    assert campaign.formed_at == at(300)
    assert (campaign.first_seen, campaign.last_seen) == (at(0), at(360))
    assert re.fullmatch(r"cmp-[0-9a-f]{12}", campaign.campaign_id)
    assert "70" in campaign.confidence_reason


def test_scenario_3_edge_evidence():
    result = _correlate(list(_scenario_3()))
    edge = _edge(result, A, C)
    assert (edge.score, edge.raw_score, edge.confidence_level) == (100, 110, ConfidenceLevel.HIGH)
    assert [(item.evidence_type, item.weight) for item in edge.evidence] == [
        (Ev.SAME_TARGET, 20), (Ev.TEMPORAL_PROXIMITY, 15), (Ev.KILL_CHAIN_HANDOFF, 35), (Ev.SHARED_PAYLOAD_SIGNATURE, 40),
    ]
    handoff = edge.evidence[2].description
    assert handoff.index(A) < handoff.index(C)  # direction: A (recon) -> C (exploitation)
    assert edge.detected_at == at(300)


def test_actors_get_campaign_ids():
    result = _correlate(list(_scenario_3()))
    campaign_id = result.campaigns[0].campaign_id
    assert {actor.source_ip: actor.campaign_ids for actor in result.actors} == {
        A: (campaign_id,), B: (campaign_id,), C: (campaign_id,),
    }


def test_campaign_id_is_deterministic():
    assert _correlate(list(_scenario_3())).campaigns[0].campaign_id == \
        _correlate(list(_scenario_3())).campaigns[0].campaign_id


# --------------------------------------------------------------------------- what is not a campaign


def test_target_and_time_alone_is_not_a_campaign():
    result = _correlate([_f("TL-001", A, 0, 60, "reconnaissance"), _f("TL-001", B, 30, 90, "reconnaissance")])
    assert result.campaigns == ()
    edge = _edge(result, A, B)
    assert (edge.score, edge.confidence_level) == (35, ConfidenceLevel.POSSIBLE)
    assert [item.evidence_type for item in edge.evidence] == [Ev.SAME_TARGET, Ev.TEMPORAL_PROXIMITY]


def test_botnet_like_noise_has_no_campaign():
    findings = [_f("TL-001", ip, i * 30, i * 30 + 20, "reconnaissance") for i, ip in enumerate((A, B, C, D))]
    findings += [_f("TL-004", ip, i * 30, i * 30 + 20, None) for i, ip in enumerate((A, B))]
    result = _correlate(findings)
    assert result.campaigns == ()
    assert all(edge.score == 35 for edge in result.edges)
    assert all(actor.campaign_ids == () for actor in result.actors)


def test_window_boundary():
    inside = _correlate([_f("TL-001", A, 0, 0, "reconnaissance"), _f("TL-003", B, 600, 600, "exploitation")])
    outside = _correlate([_f("TL-001", A, 0, 0, "reconnaissance"), _f("TL-003", B, 601, 601, "exploitation")])
    assert _edge(inside, A, B).score == 70 and len(inside.campaigns) == 1
    assert outside.edges == () and outside.campaigns == ()


def test_gap_is_measured_between_evidence_intervals():
    # A's finding lasts until 500, so B at 1000 is 500 s after A's last evidence: inside the window.
    result = _correlate([_f("TL-001", A, 0, 500, "reconnaissance"), _f("TL-003", B, 1000, 1000, "exploitation")])
    assert _edge(result, A, B).score == 70


def test_overlapping_intervals_have_zero_gap():
    result = _correlate([_f("TL-001", A, 0, 100, "reconnaissance"), _f("TL-003", B, 50, 150, "exploitation")])
    temporal = _edge(result, A, B).evidence[1]
    assert temporal.evidence_type is Ev.TEMPORAL_PROXIMITY
    assert "overlap" in temporal.description


def test_different_targets_are_not_correlated():
    result = _correlate([_f("TL-001", A, 0, 10, "reconnaissance", target="web-server-01"),
                         _f("TL-003", B, 20, 30, "exploitation", target="web-server-02")])
    assert result.edges == () and result.campaigns == ()


def test_handoff_requires_earlier_stage_first():
    result = _correlate([_f("TL-003", A, 0, 10, "exploitation"), _f("TL-001", B, 100, 110, "reconnaissance")])
    assert _edge(result, A, B).score == 35


def test_same_stage_is_not_a_handoff():
    result = _correlate([_f("TL-001", A, 0, 10, "reconnaissance"), _f("TL-001", B, 100, 110, "reconnaissance")])
    assert _edge(result, A, B).score == 35


def test_null_stage_never_hands_off():
    result = _correlate([_f("TL-004", A, 0, 10, None), _f("TL-003", B, 100, 110, "exploitation")])
    assert _edge(result, A, B).score == 35


def test_shared_payload_must_be_identical():
    same = _correlate([_f("TL-003", A, 0, 10, "exploitation", payload=("sig1",)),
                       _f("TL-003", B, 100, 110, "exploitation", payload=("sig1",))])
    different = _correlate([_f("TL-003", A, 0, 10, "exploitation", payload=("sig1",)),
                            _f("TL-003", B, 100, 110, "exploitation", payload=("sig2",))])
    assert _edge(same, A, B).score == 75 and len(same.campaigns) == 1
    assert _edge(different, A, B).score == 35 and different.campaigns == ()


# --------------------------------------------------------------------------- confidence and grouping


def test_confidence_is_weakest_necessary_link():
    # A-B 100, A-C 100, B-C 70: the spanning tree needs only the two 100 edges.
    findings = [
        _f("TL-001", A, 0, 10, "reconnaissance", payload=("sigX", "sigZ")),
        _f("TL-002", B, 50, 60, "initial_access", payload=("sigZ",)),
        _f("TL-003", C, 100, 110, "exploitation", payload=("sigX",)),
    ]
    campaign = _correlate(findings).campaigns[0]
    assert sorted(e.score for e in campaign.edges) == [70, 100, 100]
    assert (campaign.confidence_score, campaign.confidence_level) == (100, ConfidenceLevel.HIGH)


def test_chain_confidence_is_bottleneck():
    # A-B 100 and B-C 70; A and C are too far apart to link directly.
    findings = [
        _f("TL-001", A, 0, 10, "reconnaissance", payload=("sigX",)),
        _f("TL-002", B, 500, 510, "initial_access", payload=("sigX",)),
        _f("TL-003", C, 1050, 1060, "exploitation"),
    ]
    result = _correlate(findings)
    assert [(e.ip_a, e.ip_b, e.score) for e in result.edges] == [(A, B, 100), (B, C, 70)]
    campaign = result.campaigns[0]
    assert campaign.actor_ips == (A, B, C)
    assert campaign.confidence_score == 70


def test_two_separate_campaigns_on_one_target():
    findings = [
        _f("TL-001", A, 0, 10, "reconnaissance"), _f("TL-003", B, 100, 110, "exploitation"),
        _f("TL-001", C, 5000, 5010, "reconnaissance"), _f("TL-003", D, 5100, 5110, "exploitation"),
    ]
    result = _correlate(findings)
    assert [c.actor_ips for c in result.campaigns] == [(A, B), (C, D)]


def test_actor_in_two_campaigns():
    findings = [
        _f("TL-001", A, 0, 10, "reconnaissance", target="web-server-01"),
        _f("TL-003", B, 100, 110, "exploitation", target="web-server-01"),
        _f("TL-001", B, 200, 210, "reconnaissance", target="web-server-02"),
        _f("TL-003", C, 300, 310, "exploitation", target="web-server-02"),
    ]
    result = _correlate(findings)
    assert [(c.target, c.actor_ips) for c in result.campaigns] == [("web-server-01", (A, B)), ("web-server-02", (B, C))]
    actor_b = next(actor for actor in result.actors if actor.source_ip == B)
    assert actor_b.campaign_ids == tuple(sorted(c.campaign_id for c in result.campaigns))


def test_input_order_does_not_matter():
    findings = [*_scenario_3(), _f("TL-001", D, 40, 50, "reconnaissance")]
    risk = assess_risk([], findings, CONFIG.risk, CONFIG.dedup)
    expected = correlate(risk.findings, risk.actors, CONFIG.correlation)
    shuffled = list(risk.findings)
    random.Random(3).shuffle(shuffled)
    assert correlate(shuffled, risk.actors, CONFIG.correlation) == expected


def test_no_findings():
    result = correlate([], [], CONFIG.correlation)
    assert (result.campaigns, result.edges, result.actors) == ((), (), ())


# --------------------------------------------------------------------------- end to end


def test_detector_risk_and_correlation_together():
    payload = "id=1%27%20OR%201=1--"
    events = [http_event(seconds=s, ip=A, path="/admin") for s in (0, 20, 40)]
    events.append(http_event(seconds=60, ip=A, path="/admin", query=payload))
    events += [auth_event(seconds=s, ip=B) for s in (120, 130, 140, 150, 160)]
    events.append(http_event(seconds=300, ip=C, path="/products", query=payload))
    events.append(http_event(seconds=310, ip=D, path="/index.html"))

    detection = detect(events, load_rules(DEFAULT_RULES_DIR, CONFIG), CONFIG.dedup)
    risk = assess_risk(events, detection.findings, CONFIG.risk, CONFIG.dedup)
    result = correlate(risk.findings, risk.actors, CONFIG.correlation)

    assert len(result.campaigns) == 1
    campaign = result.campaigns[0]
    assert campaign.actor_ips == (A, B, C)
    assert (campaign.confidence_score, campaign.confidence_level) == (70, ConfidenceLevel.STRONG)
    # A-C: A's SQLi probe and C's SQLi share the payload (75); A's recon -> C would only be 70.
    assert _edge(result, A, C).score == 75
    assert [item.evidence_type for item in _edge(result, A, C).evidence] == [
        Ev.SAME_TARGET, Ev.TEMPORAL_PROXIMITY, Ev.SHARED_PAYLOAD_SIGNATURE,
    ]
    actor_d = next(actor for actor in result.actors if actor.source_ip == D)
    assert actor_d.campaign_ids == ()


def test_shared_trivial_query_does_not_link_actors():
    # Phase 1 review item F1: two unrelated scanners that both request /admin?lang=en
    # used to become a 75-point STRONG campaign through the recon findings' signatures.
    events = [http_event(seconds=0, ip=A, path="/admin", query="lang=en"),
              http_event(seconds=240, ip=B, path="/admin", query="lang=en")]
    detection = detect(events, load_rules(DEFAULT_RULES_DIR, CONFIG), CONFIG.dedup)
    risk = assess_risk(events, detection.findings, CONFIG.risk, CONFIG.dedup)
    result = correlate(risk.findings, risk.actors, CONFIG.correlation)
    assert _edge(result, A, B).score == 35
    assert result.campaigns == ()

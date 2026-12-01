"""Scenario 3 (coordinated attack): campaign grouping, traceability and the unrelated scanner."""

from pathlib import Path

import pytest

from engine.cli import run_analysis
from engine.config import DEFAULT_CONFIG_PATH
from engine.models import ConfidenceLevel, CorrelationEvidenceType, sha256_hex
from engine.rule_loader import DEFAULT_RULES_DIR

SCENARIO = Path(__file__).resolve().parents[2] / "data" / "scenarios" / "scenario_3_coordinated_attack"
RECON, ACCESS, EXPLOIT, SCANNER = "203.0.113.70", "198.51.100.90", "192.0.2.80", "192.0.2.99"


@pytest.fixture(scope="module")
def result():
    return run_analysis(SCENARIO, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)


def test_unrelated_scanner_is_not_grouped(result):
    scanner_edges = [e for e in result.correlation.edges if SCANNER in (e.ip_a, e.ip_b)]
    assert len(scanner_edges) == 3
    assert {(e.score, e.confidence_level) for e in scanner_edges} == {(35, ConfidenceLevel.POSSIBLE)}
    scanner = next(actor for actor in result.correlation.actors if actor.source_ip == SCANNER)
    assert scanner.campaign_ids == ()


def test_every_campaign_member_and_finding_is_traceable(result):
    campaign = result.correlation.campaigns[0]
    actors = {actor.source_ip: actor for actor in result.correlation.actors}
    findings = {finding.finding_id: finding for finding in result.risk.findings}
    for ip in campaign.actor_ips:
        assert actors[ip].campaign_ids == (campaign.campaign_id,)
    used = [(findings[fid].source_ip, findings[fid].rule_id) for fid in campaign.finding_ids]
    assert used == [(RECON, "TL-001"), (RECON, "TL-003"), (ACCESS, "TL-002"), (EXPLOIT, "TL-003")]
    for edge in campaign.edges:
        assert {findings[edge.finding_id_a].source_ip, findings[edge.finding_id_b].source_ip} == {edge.ip_a, edge.ip_b}


def test_shared_payload_is_the_identical_probe(result):
    campaign = result.correlation.campaigns[0]
    edge = next(e for e in campaign.edges if {e.ip_a, e.ip_b} == {EXPLOIT, RECON})
    payload = next(i for i in edge.evidence if i.evidence_type is CorrelationEvidenceType.SHARED_PAYLOAD_SIGNATURE)
    assert sha256_hex("id=1' or '1'='1".encode("utf-8")) in payload.description


def test_handoff_direction_follows_the_kill_chain(result):
    campaign = result.correlation.campaigns[0]
    for edge in campaign.edges:
        for item in edge.evidence:
            if item.evidence_type is CorrelationEvidenceType.KILL_CHAIN_HANDOFF:
                earlier, later = item.description.split(" followed by ")
                assert ("reconnaissance" in earlier and "initial_access" in later) or \
                       ("initial_access" in earlier and "exploitation" in later)


def test_successful_login_after_brute_force_is_visible(result):
    # No rule detects success-after-failures (a documented limitation), but the event is in the actor's timeline.
    actor = next(a for a in result.correlation.actors if a.source_ip == ACCESS)
    assert actor.timeline[-1].summary == "auth_success for user webadmin"

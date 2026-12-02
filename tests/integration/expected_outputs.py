"""Project an analysis result into the compact shape of tests/fixtures/expected/*.yaml.

The expected files are written by hand from each scenario's design. This projection
keeps only what those files describe, so a test can compare the two exactly.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from engine.exporter import AnalysisResult
from engine.models import format_utc
from engine.yaml_utils import load_yaml_strict

EXPECTED_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "expected"


def load_expected(scenario_id: str) -> dict[str, Any]:
    path = EXPECTED_DIR / f"{scenario_id}.yaml"
    return load_yaml_strict(path.read_text(encoding="utf-8"), str(path))


def project(result: AnalysisResult, actor_ips: Iterable[str]) -> dict[str, Any]:
    """Return summary, findings, campaigns and the requested actors in the expected-file shape."""
    risk, correlation, parse = result.risk, result.correlation, result.parse_result
    findings = sorted(risk.findings, key=lambda f: (f.timestamp, f.rule_id, f.source_ip))
    actors = {actor.source_ip: actor for actor in correlation.actors}
    event_counts: dict[str, Counter[str]] = {}
    for event in parse.events:
        event_counts.setdefault(event.source_ip, Counter())[event.event_type.value] += 1

    return {
        "scenario_id": result.scenario.scenario_id,
        "summary": {
            "total_findings": len(risk.findings),
            "total_alerts": sum(1 for f in risk.findings if f.status is not None and f.status.value == "ALERT"),
            "total_campaigns": len(correlation.campaigns),
            "total_parse_errors": len(parse.parse_errors),
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "source_ip": f.source_ip,
                "timestamp": format_utc(f.timestamp),
                "events": len(f.event_ids),
                "score_contribution": f.score_contribution,
                "status": f.status.value if f.status is not None else None,
                "alert_reason": f.alert_reason,
            }
            for f in findings
        ],
        "actors": {
            ip: {
                "risk_score": actors[ip].risk_score,
                "risk_level": actors[ip].risk_level.value,
                "status": actors[ip].status.value,
                "findings": len(actors[ip].finding_ids),
                "event_counts": dict(sorted(event_counts.get(ip, Counter()).items())),
            }
            for ip in actor_ips
        },
        "campaigns": [
            {
                "target": campaign.target,
                "actor_ips": list(campaign.actor_ips),
                "confidence_score": campaign.confidence_score,
                "confidence_level": campaign.confidence_level.value,
                "formed_at": format_utc(campaign.formed_at),
                "edges": [
                    {"ip_a": e.ip_a, "ip_b": e.ip_b, "score": e.score,
                     "evidence": [item.evidence_type.value for item in e.evidence]}
                    for e in campaign.edges
                ],
                "spanning_edges": [[e.ip_a, e.ip_b] for e in campaign.spanning_edges],
            }
            for campaign in correlation.campaigns
        ],
    }


def restrict_to_expected_keys(actual: Any, expected: Any) -> Any:
    """For mappings inside ``actors`` and ``campaigns``, keep only the keys the expected file lists.

    Expected files may leave out details that are not part of a scenario's story (for
    example random benign event counts); everything they do list is compared exactly.
    """
    if isinstance(expected, dict) and isinstance(actual, dict):
        return {key: restrict_to_expected_keys(actual.get(key), value) for key, value in expected.items()}
    if isinstance(expected, list) and isinstance(actual, list) and len(expected) == len(actual):
        return [restrict_to_expected_keys(a, e) for a, e in zip(actual, expected, strict=True)]
    return actual

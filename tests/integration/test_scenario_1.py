"""Scenario 1 (botnet noise): reproducible data and its expected analysis results."""

import ipaddress
import subprocess
import sys
from pathlib import Path

from engine.cli import run_analysis
from engine.config import DEFAULT_CONFIG_PATH, load_config
from engine.models import Severity, Status
from engine.rule_loader import DEFAULT_RULES_DIR

ROOT = Path(__file__).resolve().parents[2]
SCENARIO = ROOT / "data" / "scenarios" / "scenario_1_botnet_noise"
GENERATOR = ROOT / "scripts" / "generate_scenarios.py"
DOCUMENTATION_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
BOTS = ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"]
ADMIN = "192.0.2.50"
VISITORS = [f"198.51.100.{n}" for n in range(20, 30)]


def test_generator_reproduces_committed_scenario_1(tmp_path):
    completed = subprocess.run(
        [sys.executable, str(GENERATOR), "--output", str(tmp_path)],
        capture_output=True, text=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    generated = tmp_path / "scenario_1_botnet_noise"
    for name in ("access.log", "auth.log", "scenario.yaml"):
        assert (generated / name).read_bytes() == (SCENARIO / name).read_bytes(), name


def test_scenario_1_uses_documentation_ranges_only():
    result = run_analysis(SCENARIO, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)
    for event in result.parse_result.events:
        address = ipaddress.ip_address(event.source_ip)
        assert any(address in network for network in DOCUMENTATION_NETWORKS), event.source_ip


def test_scenario_1_expected_results():
    result = run_analysis(SCENARIO, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)
    findings = result.risk.findings
    actors = {actor.source_ip: actor for actor in result.correlation.actors}

    assert len(result.parse_result.events) > 150
    assert result.correlation.campaigns == ()
    threshold = load_config().correlation.campaign_threshold
    assert all(edge.score < threshold for edge in result.correlation.edges)
    assert [f for f in findings if f.status is Status.ALERT] == []
    assert {f.severity for f in findings} <= {Severity.LOW, Severity.MEDIUM}
    assert {f.rule_id for f in findings} == {"TL-001", "TL-004"}
    assert max(actor.risk_score for actor in actors.values()) < 20

    for bot in BOTS:
        assert "TL-001" in {f.rule_id for f in findings if f.source_ip == bot}, bot
    admin_findings = [f for f in findings if f.source_ip == ADMIN]
    assert [(f.rule_id, f.status) for f in admin_findings] == [("TL-001", Status.OBSERVED)]
    for visitor in VISITORS:
        assert actors[visitor].finding_ids == (), visitor

    assert "invalid_request_line" in {error.reason for error in result.parse_result.parse_errors}
    assert any(line.reason == "unsupported_message" for line in result.parse_result.skipped_lines)

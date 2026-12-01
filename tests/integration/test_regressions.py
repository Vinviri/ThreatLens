"""Regression tests: one test per bug found while building ThreatLens (brief §12-D).

Bugs whose regression test lives next to the feature it protects:

- Phase 1 review S1, symlinked scenario log files were read:
  test_end_to_end_properties.py::test_link_check_runs_without_symlink_privileges
- Phase 1 review F1, a shared trivial query (?lang=en) linked unrelated actors:
  test_correlation_engine.py::test_shared_trivial_query_does_not_link_actors
- Phase 2, a cut-off "Invalid user" sshd message was skipped instead of rejected:
  test_negative_cases.py::test_incomplete_auth_records_are_rejected
- Windows wrote CRLF in text mode, which would change bytes between operating systems:
  test_exporter.py::test_written_file_uses_lf
"""

import json
import re
from pathlib import Path

from factories import auth_event

from engine.cli import main
from engine.config import DedupConfig, load_config
from engine.detector import detect
from engine.exporter import OUTPUT_FILE_NAME
from engine.models import RuleSet
from engine.rule_loader import DEFAULT_RULES_DIR, load_rules

SCENARIO_1 = Path(__file__).resolve().parents[2] / "data" / "scenarios" / "scenario_1_botnet_noise"


def test_detection_reason_grammar_with_one_duplicate():
    """Session 5: the reason said "1 duplicate line that were not counted"."""
    rule = next(r for r in load_rules(DEFAULT_RULES_DIR, load_config()).rules if r.rule_id == "TL-002")
    failures = [auth_event(seconds=s) for s in (0, 10, 20, 30)]
    duplicate = auth_event(seconds=30, duplicate_of=failures[-1].event_id)
    fifth = auth_event(seconds=40)
    finding = detect(failures + [duplicate, fifth], RuleSet((rule,), "rs-test"),
                     DedupConfig(window_seconds=300, max_windows_per_rule=3)).findings[0]
    assert "including 1 duplicate line that was not counted." in finding.detection_reason


def test_generated_at_has_whole_seconds(tmp_path):
    """Session 8: generated_at carried microseconds, unlike every other timestamp."""
    assert main(["analyze", "--scenario", str(SCENARIO_1), "--output", str(tmp_path)]) == 0
    document = json.loads((tmp_path / SCENARIO_1.name / OUTPUT_FILE_NAME).read_text(encoding="utf-8"))
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", document["metadata"]["generated_at"])


def test_missing_scenario_error_names_the_path_once(tmp_path, capsys):
    """Session 8: the message repeated the path and called scenario.yaml a "config file"."""
    missing = tmp_path / "no_such_scenario"
    assert main(["analyze", "--scenario", str(missing), "--output", str(tmp_path / "out")]) == 1
    error = capsys.readouterr().err.strip()
    assert error == f"error: file not found: {missing / 'scenario.yaml'}"

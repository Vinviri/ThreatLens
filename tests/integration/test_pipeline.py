"""Integration tests: raw log files -> CLI -> analysis_output.json."""

import json
import shutil
from pathlib import Path

import pytest

from engine.cli import main, run_analysis
from engine.config import DEFAULT_CONFIG_PATH
from engine.exporter import OUTPUT_FILE_NAME
from engine.rule_loader import DEFAULT_RULES_DIR

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SCENARIO_YAML = """\
scenario_id: scenario_test
title: Pipeline test
year: 2026
timezone: Asia/Jakarta
sources:
  - {file: access.log, log_source: nginx, target: web-server-01}
  - {file: auth.log, log_source: auth, target: web-server-01}
"""


@pytest.fixture
def scenario_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "scenarios" / "scenario_test"
    directory.mkdir(parents=True)
    (directory / "scenario.yaml").write_text(SCENARIO_YAML, encoding="utf-8")
    shutil.copyfile(FIXTURES / "nginx_sample.log", directory / "access.log")
    shutil.copyfile(FIXTURES / "auth_sample.log", directory / "auth.log")
    return directory


def _cli(scenario: Path, output: Path, *extra: str) -> int:
    return main(["analyze", "--scenario", str(scenario), "--output", str(output), *extra])


def test_run_analysis_runs_every_stage(scenario_dir):
    result = run_analysis(scenario_dir, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)
    assert result.scenario.scenario_id == "scenario_test"
    assert len(result.parse_result.events) == 7
    assert [e.reason for e in result.parse_result.parse_errors] == ["invalid_ip", "hostname_mismatch"]
    assert sorted(f.rule_id for f in result.risk.findings) == ["TL-001", "TL-003", "TL-004"]
    assert len(result.correlation.actors) == 3


def test_cli_writes_output(scenario_dir, tmp_path, capsys):
    output = tmp_path / "output"
    assert _cli(scenario_dir, output) == 0
    path = output / "scenario_test" / OUTPUT_FILE_NAME
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["summary"]["total_findings"] == 3
    assert document["metadata"]["scenario"]["scenario_id"] == "scenario_test"
    printed = capsys.readouterr().out
    assert "findings: 3" in printed
    assert str(path) in printed


def test_two_runs_identical_except_generated_at(scenario_dir, tmp_path):
    first_root, second_root = tmp_path / "first", tmp_path / "second"
    assert _cli(scenario_dir, first_root) == 0
    assert _cli(scenario_dir, second_root) == 0
    first = json.loads((first_root / "scenario_test" / OUTPUT_FILE_NAME).read_text(encoding="utf-8"))
    second = json.loads((second_root / "scenario_test" / OUTPUT_FILE_NAME).read_text(encoding="utf-8"))
    first["metadata"].pop("generated_at")
    second["metadata"].pop("generated_at")
    assert first == second


def test_cli_reports_input_errors(scenario_dir, tmp_path, capsys):
    output = tmp_path / "output"
    assert _cli(tmp_path / "missing_scenario", output) == 1
    error = capsys.readouterr().err
    assert error.startswith("error: ") and "not found" in error and "Traceback" not in error

    bad_rules = tmp_path / "bad_rules"
    bad_rules.mkdir()
    (bad_rules / "broken.yaml").write_text("id: [TL-001", encoding="utf-8")
    assert _cli(scenario_dir, output, "--rules", str(bad_rules)) == 1
    assert "broken.yaml" in capsys.readouterr().err

    (scenario_dir / "auth.log").unlink()
    assert _cli(scenario_dir, output) == 1
    assert "auth.log" in capsys.readouterr().err
    assert not (output / "scenario_test" / OUTPUT_FILE_NAME).exists()


def test_cli_requires_a_command():
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code == 2

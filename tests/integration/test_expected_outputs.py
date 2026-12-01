"""Every scenario: the generator is reproducible and the engine matches the hand-written expected file."""

import subprocess
import sys
from pathlib import Path

import pytest
from expected_outputs import load_expected, project, restrict_to_expected_keys

from engine.cli import run_analysis
from engine.config import DEFAULT_CONFIG_PATH
from engine.rule_loader import DEFAULT_RULES_DIR

ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = ROOT / "data" / "scenarios"
GENERATOR = ROOT / "scripts" / "generate_scenarios.py"
SCENARIO_IDS = ["scenario_1_botnet_noise", "scenario_2_low_and_slow", "scenario_3_coordinated_attack"]
SCENARIO_FILES = ("access.log", "auth.log", "scenario.yaml")


@pytest.fixture(scope="module")
def regenerated(tmp_path_factory) -> Path:
    output = tmp_path_factory.mktemp("generated")
    completed = subprocess.run([sys.executable, str(GENERATOR), "--output", str(output)],
                               capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    return output


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_generator_reproduces_committed_files(regenerated, scenario_id):
    for name in SCENARIO_FILES:
        assert (regenerated / scenario_id / name).read_bytes() == (SCENARIOS_DIR / scenario_id / name).read_bytes(), name


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_engine_matches_expected_output(scenario_id):
    expected = load_expected(scenario_id)
    result = run_analysis(SCENARIOS_DIR / scenario_id, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)
    actual = project(result, expected["actors"].keys())

    assert actual["scenario_id"] == scenario_id
    assert actual["summary"] == expected["summary"]
    assert actual["findings"] == expected["findings"]
    assert restrict_to_expected_keys(actual["actors"], expected["actors"]) == expected["actors"]
    assert restrict_to_expected_keys(actual["campaigns"], expected["campaigns"]) == expected["campaigns"]

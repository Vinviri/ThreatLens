"""Unit tests for engine.config.load_scenario: validating a scenario folder's scenario.yaml."""

from pathlib import Path

import pytest

from engine.config import ConfigError, ScenarioConfig, SourceSpec, load_scenario
from engine.models import LogSource

SCENARIO_ID = "scenario_test"
VALID_SCENARIO = """\
scenario_id: scenario_test
title: Test scenario
description: Used by unit tests.
year: 2026
timezone: Asia/Jakarta
sources:
  - {file: access.log, log_source: nginx, target: web-server-01}
  - {file: auth.log, log_source: auth, target: web-server-01}
"""


def _scenario_dir(tmp_path: Path, text: str, folder: str = SCENARIO_ID) -> Path:
    directory = tmp_path / folder
    directory.mkdir()
    (directory / "scenario.yaml").write_text(text, encoding="utf-8")
    return directory


def _load_variant(tmp_path: Path, old: str, new: str) -> ScenarioConfig:
    assert old in VALID_SCENARIO, f"test setup error: {old!r} not in VALID_SCENARIO"
    return load_scenario(_scenario_dir(tmp_path, VALID_SCENARIO.replace(old, new)))


def test_valid_scenario_loads(tmp_path):
    directory = _scenario_dir(tmp_path, VALID_SCENARIO)
    scenario = load_scenario(directory)
    assert scenario == ScenarioConfig(
        scenario_id="scenario_test",
        title="Test scenario",
        description="Used by unit tests.",
        year=2026,
        timezone="Asia/Jakarta",
        sources=(
            SourceSpec(file="access.log", log_source=LogSource.NGINX, target="web-server-01"),
            SourceSpec(file="auth.log", log_source=LogSource.AUTH, target="web-server-01"),
        ),
        directory=directory,
    )


def test_description_is_optional(tmp_path):
    assert _load_variant(tmp_path, "description: Used by unit tests.\n", "").description is None


def test_scenario_id_must_match_folder_name(tmp_path):
    with pytest.raises(ConfigError, match="folder name"):
        load_scenario(_scenario_dir(tmp_path, VALID_SCENARIO, folder="other_folder"))


def test_rejects_invalid_scenario_id(tmp_path):
    text = VALID_SCENARIO.replace("scenario_id: scenario_test", "scenario_id: Scenario-Test")
    with pytest.raises(ConfigError, match="scenario_id"):
        load_scenario(_scenario_dir(tmp_path, text, folder="Scenario-Test"))


@pytest.mark.parametrize("bad_name", [
    "../../secret.log", "/etc/passwd", "C:\\logs\\a.log", "logs/a.log", ".hidden", "a..log", "",
    "NUL", "con.log", "COM1",
])
def test_rejects_unsafe_file_names(tmp_path, bad_name):
    with pytest.raises(ConfigError, match=r"sources\[0\]\.file"):
        _load_variant(tmp_path, "file: access.log", f"file: '{bad_name}'")


def test_rejects_duplicate_file(tmp_path):
    with pytest.raises(ConfigError, match="more than once"):
        _load_variant(tmp_path, "file: auth.log", "file: access.log")


def test_rejects_unknown_log_source(tmp_path):
    with pytest.raises(ConfigError, match=r"sources\[1\]\.log_source"):
        _load_variant(tmp_path, "log_source: auth", "log_source: apache")


def test_rejects_invalid_target(tmp_path):
    with pytest.raises(ConfigError, match=r"sources\[0\]\.target"):
        _load_variant(tmp_path, "nginx, target: web-server-01", "nginx, target: web server")


def test_rejects_unknown_source_key(tmp_path):
    with pytest.raises(ConfigError, match=r"sources\[0\]\.format"):
        _load_variant(tmp_path, "target: web-server-01}\n  - {file: auth.log",
                      "target: web-server-01, format: x}\n  - {file: auth.log")


@pytest.mark.parametrize("bad_zone", ["Mars/Olympus", "../../etc/passwd", "/usr/share/zoneinfo/UTC", ""])
def test_rejects_bad_timezone(tmp_path, bad_zone):
    with pytest.raises(ConfigError, match="timezone"):
        _load_variant(tmp_path, "timezone: Asia/Jakarta", f"timezone: '{bad_zone}'")


@pytest.mark.parametrize("bad_year", ["true", "1969", "10000", "'2026'"])
def test_rejects_bad_year(tmp_path, bad_year):
    with pytest.raises(ConfigError, match="year"):
        _load_variant(tmp_path, "year: 2026", f"year: {bad_year}")


def test_rejects_empty_sources(tmp_path):
    text = VALID_SCENARIO.split("sources:")[0] + "sources: []\n"
    with pytest.raises(ConfigError, match="sources"):
        load_scenario(_scenario_dir(tmp_path, text))


def test_rejects_unknown_top_level_key(tmp_path):
    with pytest.raises(ConfigError, match="unknown config key: author"):
        _load_variant(tmp_path, "year: 2026", "year: 2026\nauthor: someone")


def test_missing_scenario_file(tmp_path):
    directory = tmp_path / SCENARIO_ID
    directory.mkdir()
    with pytest.raises(ConfigError, match="not found"):
        load_scenario(directory)

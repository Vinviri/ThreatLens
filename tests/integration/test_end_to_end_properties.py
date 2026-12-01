"""End-to-end guarantees checked during the Phase 1 review.

- Determinism does not depend on Python's hash seed (set iteration order).
- Every evidence item in the output points to its exact source line and hash.
- An empty scenario still produces a valid report.
- Scenario log files must be regular files inside the scenario folder.
"""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from engine.cli import main, run_analysis
from engine.config import DEFAULT_CONFIG_PATH
from engine.exporter import OUTPUT_FILE_NAME
from engine.parsers import LogFileError
from engine.rule_loader import DEFAULT_RULES_DIR

ROOT = Path(__file__).resolve().parents[2]
SCENARIO_1 = ROOT / "data" / "scenarios" / "scenario_1_botnet_noise"
SCENARIO_YAML = """\
scenario_id: {scenario_id}
title: Review test
year: 2026
timezone: Asia/Jakarta
sources:
  - {{file: access.log, log_source: nginx, target: web-server-01}}
  - {{file: auth.log, log_source: auth, target: web-server-01}}
"""


def _scenario(tmp_path: Path, scenario_id: str, access: bytes = b"", auth: bytes = b"") -> Path:
    directory = tmp_path / scenario_id
    directory.mkdir()
    (directory / "scenario.yaml").write_text(SCENARIO_YAML.format(scenario_id=scenario_id), encoding="utf-8")
    (directory / "access.log").write_bytes(access)
    (directory / "auth.log").write_bytes(auth)
    return directory


def _report_without_timestamp(path: Path) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if '"generated_at"' not in line)


def test_output_is_identical_across_python_hash_seeds(tmp_path):
    reports = []
    for seed in ("1", "2"):
        output = tmp_path / f"seed{seed}"
        environment = {**os.environ, "PYTHONHASHSEED": seed}
        completed = subprocess.run(
            [sys.executable, "-m", "engine.cli", "analyze", "--scenario", str(SCENARIO_1), "--output", str(output)],
            capture_output=True, text=True, env=environment, check=False, cwd=ROOT,
        )
        assert completed.returncode == 0, completed.stderr
        reports.append(_report_without_timestamp(output / SCENARIO_1.name / OUTPUT_FILE_NAME))
    assert reports[0] == reports[1]


def test_evidence_points_to_exact_source_lines(tmp_path):
    assert main(["analyze", "--scenario", str(SCENARIO_1), "--output", str(tmp_path)]) == 0
    document = json.loads((tmp_path / SCENARIO_1.name / OUTPUT_FILE_NAME).read_text(encoding="utf-8"))
    source_lines = {name: (SCENARIO_1 / name).read_bytes().split(b"\n") for name in ("access.log", "auth.log")}
    checked = 0
    for finding in document["findings"]:
        assert hashlib.sha256(finding["matched_rule_yaml"].encode("utf-8")).hexdigest() == finding["rule_sha256"]
        assert finding["event_ids"] == [item["event_id"] for item in finding["evidence"]]
        for item in finding["evidence"]:
            raw = source_lines[item["source_file"]][item["line_number"] - 1]
            assert raw.decode("utf-8") == item["raw_log"]
            assert hashlib.sha256(raw).hexdigest() == item["raw_sha256"]
            checked += 1
    assert checked > 0


def test_empty_scenario_produces_valid_report(tmp_path):
    directory = _scenario(tmp_path, "scenario_empty")
    assert main(["analyze", "--scenario", str(directory), "--output", str(tmp_path / "out")]) == 0
    document = json.loads((tmp_path / "out" / "scenario_empty" / OUTPUT_FILE_NAME).read_text(encoding="utf-8"))
    assert set(document["summary"].values()) == {0}
    assert document["actors"] == [] and document["timeline"] == []


def test_link_check_runs_without_symlink_privileges(tmp_path, monkeypatch):
    # Creating symlinks needs extra privileges on Windows, so simulate one.
    directory = _scenario(tmp_path, "scenario_fake_link")
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "auth.log" or original(self))
    with pytest.raises(LogFileError, match="symbolic link"):
        run_analysis(directory, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)


def test_symlinked_log_file_is_refused(tmp_path):
    outside = tmp_path / "outside.log"
    outside.write_bytes(b"not part of the scenario\n")
    directory = _scenario(tmp_path, "scenario_link")
    (directory / "auth.log").unlink()
    try:
        os.symlink(outside, directory / "auth.log")
    except (OSError, NotImplementedError):
        pytest.skip("creating symbolic links is not permitted on this system")
    with pytest.raises(LogFileError, match="symbolic link"):
        run_analysis(directory, DEFAULT_CONFIG_PATH, DEFAULT_RULES_DIR)

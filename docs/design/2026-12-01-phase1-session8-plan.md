# ThreatLens Phase 1 · Session 8 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect every stage into one command, `threatlens analyze --scenario <folder>`, that writes a deterministic `analysis_output.json`. Add a reproducible generator for Scenario 1 (botnet noise).

**Architecture:**
- `engine/exporter.py` turns an `AnalysisResult` (every stage's output) into a JSON document and writes it atomically. It only copies results; it never changes them.
- `engine/cli.py` runs the pipeline: load config, scenario and rules; parse; detect; assess risk; correlate; export. Expected input errors become a one-line message and exit code 1.
- `scripts/generate_scenarios.py` writes the scenario folders from a fixed seed and fixed timestamps.

**Tech Stack:** Python 3.11 standard library (`json`, `argparse`, `tempfile`, `os.replace`).

**Spec:** brief §11, §13 (Scenario 1), §16, §19 Phase 1; design §6.7, D2, D7.

## Global Constraints

- JSON is written with `sort_keys=True`, `indent=2`, UTF-8 and LF line endings. Only `metadata.generated_at` differs between runs.
- The file is written atomically: a temporary file in the same folder, `fsync`, then `os.replace`. Nothing is left behind on failure.
- Output goes only to `<output root>/<scenario_id>/analysis_output.json`. The resolved path must stay inside the output root.
- Datetimes are written as `YYYY-MM-DDTHH:MM:SSZ`; enums as their values.
- Scenario data uses only documentation IP ranges and invented usernames.

## Review Focus

1. Two runs on the same input must give byte-identical JSON apart from `generated_at`, also on Windows, where text mode would otherwise write CRLF. → `test_two_runs_identical_except_generated_at`, `test_written_file_uses_lf`
2. A crash halfway through writing must not leave a half-written `analysis_output.json` or stray temporary files. → `test_failed_write_leaves_no_files`
3. A missing scenario folder, broken rule or unreadable log should give a clear message and exit code 1, not a traceback. → `test_cli_reports_input_errors`
4. The generator must reproduce the committed Scenario 1 files byte for byte. → `test_generator_reproduces_committed_scenario_1`
5. Scenario 1's benign traffic must not raise alerts. That includes search terms like "union jack" and an administrator opening `/admin`. → `test_scenario_1_expected_results`

---

### Task 1: Exporter

**Files:**
- Create: `engine/exporter.py`
- Test: `tests/unit/test_exporter.py`

**Interfaces:**
- Consumes: `ScenarioConfig`, `ThreatLensConfig`, `RuleSet`, `ParseResult`, `DetectionResult`, `RiskAssessment`, `CorrelationResult`.
- Produces:
  - `OUTPUT_FILE_NAME = "analysis_output.json"`, `SCHEMA_VERSION = "1.0"`
  - `class ExportError(ValueError)`
  - `AnalysisResult(scenario, config, ruleset, parse_result, detection, risk, correlation)` (frozen)
  - `def build_report(result: AnalysisResult, generated_at: datetime) -> dict[str, Any]`
  - `def render_report(document: dict[str, Any]) -> str`
  - `def output_path_for(output_root: Path, scenario_id: str) -> Path`
  - `def write_report(text: str, path: Path) -> None`
  - `def export_analysis(result: AnalysisResult, output_root: Path, generated_at: datetime) -> Path`
- Document keys:
  - Required by the brief: `metadata`, `summary`, `actors`, `campaigns`, `findings`, `alerts`, `timeline`, `parse_errors`.
  - Added: `skipped_lines` (D7), `events`, `correlation_edges`.
  - `metadata`: `project`, `schema_version`, `engine_version`, `ruleset_version`, `generated_at`, `scenario` (`scenario_id`, `title`, `description`), `timestamp_timezone` (`"UTC"`), `configuration` (thresholds as plain mappings), `rules` (id, title, severity, risk_points, source_file, source_sha256).
  - `summary`: the brief's seven totals, plus `total_skipped_lines` and `total_correlation_edges`.
  - `alerts`: `finding_id`, `rule_id`, `title`, `severity`, `source_ip`, `target`, `timestamp`, `alert_reason`.
  - `timeline`: all actors' timelines merged, in the actor timeline order.

- [ ] Tests first, run → FAIL, implement, run → PASS.

### Task 2: CLI and pipeline

**Files:**
- Create: `engine/cli.py`
- Modify: `pyproject.toml` (`[project.scripts] threatlens = "engine.cli:main"`), `.gitignore` (`data/output/*/`)
- Test: `tests/integration/test_pipeline.py`

**Interfaces:**
- Produces:
  - `DEFAULT_OUTPUT_ROOT`
  - `def run_analysis(scenario_dir: Path, config_path: Path, rules_dir: Path) -> AnalysisResult`
  - `def main(argv: Sequence[str] | None = None) -> int`
- Behaviour:
  - Subcommand: `analyze --scenario DIR [--config FILE] [--rules DIR] [--output DIR]`.
  - `ConfigError`, `RuleValidationError`, `LogFileError` and `ExportError` print `error: <message>` to stderr and return 1.
  - On success, print the totals and the output path, and return 0.

- [ ] Tests first, run → FAIL, implement, run → PASS.

### Task 3: Scenario 1

**Files:**
- Create: `scripts/generate_scenarios.py`, `data/scenarios/scenario_1_botnet_noise/{access.log, auth.log, scenario.yaml}` (generated)
- Test: `tests/integration/test_scenario_1.py`

- Content (seed 1337, 2026-12-01 09:00–09:30 Asia/Jakarta, target `web-server-01`):
  - **10 benign visitors** (198.51.100.20–29) with browser User-Agents. Their searches include `union jack shirt` and `how to sleep better`.
  - **One administrator** (192.0.2.50) using `/admin`. This is a documented TL-001 false positive and must stay OBSERVED.
  - **Four bots** (203.0.113.10–13), each scanning for under 5 minutes:
    - User-Agents: `zgrab`, `masscan`, `Nmap Scripting Engine`, `python-requests`;
    - probed paths: `/.env`, `/wp-login.php`, `/phpmyadmin/`, `/admin`, `/backup.zip`, random 404s;
    - one TLS handshake line, which becomes a parse error.
  - **auth.log:**
    - the admin's publickey login;
    - a visitor with 2 typos followed by a successful login;
    - one bot with 3 root failures (below the TL-002 threshold);
    - CRON lines.
- Expected results:
  - only LOW or MEDIUM findings;
  - no TL-002 or TL-003;
  - 0 alerts and 0 campaigns;
  - every actor below 20 (LOW);
  - at least one `invalid_request_line` parse error and some `unsupported_message` skips.

- [ ] Test first (reproducibility + expected results), run → FAIL, write generator, generate, run → PASS.

### Task 4: Wrap-up

- [ ] Run `threatlens analyze` on Scenario 1 twice and compare. Update design §6.7 and add §6.8 (Scenario 1). Full suite passes. Commit `feat: exporter, CLI and scenario 1 (botnet noise)`.

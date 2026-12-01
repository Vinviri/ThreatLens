# ThreatLens Phase 1 · Session 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Set up the repository and build the two foundations every later component depends on: the normalized event model and the validated configuration.

**Architecture:** A Python package `engine/` installed in editable mode. `models.py` holds immutable dataclasses and enums shared by all components. `config.py` loads `config/threatlens.yaml` into typed, validated dataclasses. `yaml_utils.py` gives every YAML reader (config now, scenarios and rules later) one strict loader.

**Tech Stack:** Python 3.11, PyYAML (`safe_load`-based loader), tzdata, pytest.

**Spec:** `docs/design/2026-12-01-threatlens-v1-design.md` (sections 6.1 and 6.6), `docs/PROJECT_BRIEF.md`.

## Global Constraints

- Python `>=3.11`.
- Runtime dependencies: `PyYAML`, `tzdata` only. Dev dependency: `pytest`.
- YAML is parsed only through `yaml.SafeLoader` (a subclass of it).
- No thresholds hardcoded in code: values come from `config/threatlens.yaml`.
- Type hints, dataclasses, docstrings on public functions; explicit exceptions.
- All timestamps in the model are timezone-aware UTC.
- `event_id` = `evt-` + first 16 hex chars of SHA-256 over `scenario_id`, `source_file`, `line_number`, raw line bytes.
- Commit at the end of the session; never push.

## Review Focus

1. A YAML boolean (`true`) where an integer is expected: Python treats `True` as `1`, so it must be rejected explicitly. → Task 3 test `test_rejects_boolean_for_integer`.
2. A duplicated YAML key: PyYAML keeps the last value silently, so the loader must reject it. → Task 3 test `test_duplicate_keys_rejected`.
3. A naive or non-UTC datetime entering `NormalizedEvent`: later sorting and windowing would silently mix timezones. → Task 2 tests `test_rejects_naive_timestamp`, `test_rejects_non_utc_timestamp`.
4. A misspelled config key (`windows_seconds`): it must be reported with its path, not ignored. → Task 3 test `test_rejects_unknown_key`.
5. Risk or confidence levels that do not start at 0 or do not strictly increase: classification would leave gaps. → Task 3 test `test_rejects_levels_not_starting_at_zero`, `test_rejects_levels_not_increasing`.

---

### Task 1: Repository and package skeleton

**Files:**
- Create: `.gitignore`, `pyproject.toml`, `README.md` (stub), `LICENSE` (MIT, "Copyright (c) 2026 Vinviri", same as PhishGuard)
- Create: `engine/__init__.py` (`__version__ = "0.1.0"`)
- Create (empty folders kept with `.gitkeep`): `rules/`, `data/raw/`, `data/scenarios/`, `data/output/`, `tests/unit/`, `tests/integration/`, `tests/fixtures/`, `scripts/`

**Interfaces:**
- Produces: importable package `engine` with `engine.__version__ == "0.1.0"`.

- [ ] **Step 1:** `git init -b main` in `D:\Agent\ThreatLens`.
- [ ] **Step 2:** Write `pyproject.toml`: setuptools build backend, `name = "threatlens"`, `requires-python = ">=3.11"`, `dependencies = ["PyYAML>=6.0", "tzdata"]`, optional `dev = ["pytest>=8"]`, packages `["engine"]`, `[tool.pytest.ini_options] testpaths = ["tests"]`. No console script yet (the CLI arrives in Session 8).
- [ ] **Step 3:** `.gitignore`: `.venv/`, `__pycache__/`, `*.py[cod]`, `.pytest_cache/`, `*.egg-info/`, `build/`, `dist/`, `dashboard/node_modules/`, `dashboard/dist/`, `.env`, `Thumbs.db`, `.DS_Store`.
- [ ] **Step 4:** Create venv and install: `py -3.11 -m venv .venv` then `.venv\Scripts\python -m pip install -e ".[dev]"`.
- [ ] **Step 5:** Verify: `.venv\Scripts\python -c "import engine, yaml, tzdata; print(engine.__version__)"` → prints `0.1.0`.

### Task 2: Normalized event model

**Files:**
- Create: `engine/models.py`
- Test: `tests/unit/test_models.py`

**Interfaces:**
- Produces:
  - `class Severity(StrEnum)`: `LOW, MEDIUM, HIGH, CRITICAL`
  - `class RiskLevel(StrEnum)`: `LOW, MEDIUM, HIGH, CRITICAL`
  - `class ConfidenceLevel(StrEnum)`: `WEAK, POSSIBLE, STRONG, HIGH`
  - `class Status(StrEnum)`: `ALERT, OBSERVED`
  - `class LogSource(StrEnum)`: `NGINX = "nginx"`, `AUTH = "auth"`
  - `class EventType(StrEnum)`: `HTTP_REQUEST = "http_request"`, `AUTH_FAILURE = "auth_failure"`, `AUTH_SUCCESS = "auth_success"`, `AUTH_INVALID_USER = "auth_invalid_user"`
  - `def sha256_hex(data: bytes) -> str`
  - `def make_event_id(scenario_id: str, source_file: str, line_number: int, raw_line: bytes) -> str`: hash input is `f"{scenario_id}\x1f{source_file}\x1f{line_number}\x1f".encode("utf-8") + raw_line`
  - `@dataclass(frozen=True, slots=True) class NormalizedEvent` with fields, in order: `event_id: str`, `timestamp: datetime`, `source_ip: str`, `target: str`, `log_source: LogSource`, `event_type: EventType`, `raw_log: str`, `raw_sha256: str`, `source_file: str`, `line_number: int`, then optional (default `None`): `method`, `path`, `query`, `decoded_target`, `status_code: int | None`, `user_agent`, `username`, `payload_signature`, `duplicate_of`. `__post_init__` raises `ValueError` if `timestamp` is naive or its UTC offset is not zero, if `source_ip` is not a valid IP (`ipaddress.ip_address`), or if `line_number < 1`.
  - `@dataclass(frozen=True, slots=True) class ParseError`: `source_file: str`, `line_number: int`, `reason: str`, `raw_log: str`
  - `@dataclass(frozen=True, slots=True) class SkippedLine`: `source_file: str`, `line_number: int`, `reason: str`
  - Finding, Actor and Campaign models are added in Sessions 5–7 with the code that creates them.

- [ ] **Step 1: Write the failing tests** in `tests/unit/test_models.py`:
  - `test_sha256_hex_known_vector`: `sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"`
  - `test_event_id_format_and_determinism`: two calls with the same input are equal, match `^evt-[0-9a-f]{16}$`
  - `test_event_id_differs_for_identical_lines_on_different_lines`: same raw bytes, line 1 vs 2 → different IDs
  - `test_valid_event_has_null_optional_fields`: an auth event built with required fields only has `method is None` and `status_code is None`
  - `test_rejects_naive_timestamp`, `test_rejects_non_utc_timestamp` (offset +07:00), `test_rejects_invalid_ip` (`"999.1.1.1"`), `test_rejects_line_number_zero` → `pytest.raises(ValueError)`
  - `test_event_is_immutable`: assigning `event.source_ip = ...` raises `dataclasses.FrozenInstanceError`
  - `test_enums_serialize_as_strings`: `str(LogSource.NGINX) == "nginx"`, `EventType.AUTH_FAILURE == "auth_failure"`
- [ ] **Step 2:** Run `.venv\Scripts\python -m pytest tests/unit/test_models.py -v` → FAIL (`ModuleNotFoundError: engine.models`).
- [ ] **Step 3:** Implement `engine/models.py` per the Interfaces block.
- [ ] **Step 4:** Run the same command → all PASS.

### Task 3: Strict YAML loader and configuration

**Files:**
- Create: `engine/yaml_utils.py`, `engine/config.py`, `config/threatlens.yaml`
- Test: `tests/unit/test_yaml_utils.py`, `tests/unit/test_config.py`

**Interfaces:**
- Consumes: `Severity`, `RiskLevel`, `ConfidenceLevel` from Task 2.
- Produces:
  - `class YamlLoadError(ValueError)`
  - `def load_yaml_strict(text: str, source_name: str) -> object`: uses a `yaml.SafeLoader` subclass whose mapping constructor raises `YamlLoadError` on duplicate keys; wraps `yaml.YAMLError` as `YamlLoadError` with `source_name` in the message.
  - `class ConfigError(ValueError)`: message names the dotted key path, e.g. `"dedup.window_seconds must be a positive integer"`.
  - Frozen dataclasses: `LimitsConfig(max_file_size_bytes: int, max_line_length: int, max_rule_pattern_length: int)`, `DedupConfig(window_seconds: int, max_windows_per_rule: int)`, `RiskConfig(levels: tuple[tuple[RiskLevel, int], ...], alert_escalation_score: int, alert_severities: frozenset[Severity])`, `CorrelationWeights(same_target: int, temporal_proximity: int, kill_chain_handoff: int, shared_payload_signature: int)`, `CorrelationConfig(window_seconds: int, campaign_threshold: int, weights: CorrelationWeights, confidence_levels: tuple[tuple[ConfidenceLevel, int], ...], kill_chain_order: tuple[str, ...])`, `ThreatLensConfig(limits, dedup, risk, correlation)`.
  - `DEFAULT_CONFIG_PATH: Path` = `<repo>/config/threatlens.yaml`
  - `def load_config(path: Path = DEFAULT_CONFIG_PATH) -> ThreatLensConfig`
  - Levels are stored sorted by minimum score; every enum member must appear exactly once; the first minimum must be 0; minimums strictly increase. Integers reject `bool`. Unknown keys are errors at every level. `kill_chain_order` is non-empty, unique, lowercase `[a-z_]+` names.
- `config/threatlens.yaml` contains exactly the values in design §6.6.

- [ ] **Step 1: Write the failing tests.**
  - `tests/unit/test_yaml_utils.py`: `test_loads_mapping` (`"a: 1"` → `{"a": 1}`); `test_duplicate_keys_rejected` (`"a: 1\na: 2"` → `YamlLoadError` mentioning `"a"`); `test_nested_duplicate_keys_rejected`; `test_python_object_tag_rejected` (`"!!python/object/apply:os.system ['echo hi']"` → `YamlLoadError`); `test_syntax_error_wrapped` (`"a: [1, 2"` → `YamlLoadError` containing the source name).
  - `tests/unit/test_config.py` (helper writes YAML text to `tmp_path`):
    - `test_shipped_config_matches_design`: `load_config()` gives `dedup.window_seconds == 300`, `dedup.max_windows_per_rule == 3`, risk levels `((LOW,0),(MEDIUM,20),(HIGH,40),(CRITICAL,60))`, `alert_escalation_score == 60`, `alert_severities == {HIGH, CRITICAL}`, `correlation.window_seconds == 600`, `campaign_threshold == 60`, weights `(20, 15, 35, 40)`, confidence `((WEAK,0),(POSSIBLE,30),(STRONG,60),(HIGH,80))`, `kill_chain_order == ("reconnaissance", "initial_access", "exploitation")`, `limits.max_line_length == 8192`
    - `test_rejects_boolean_for_integer` (`dedup.window_seconds: true`)
    - `test_rejects_non_positive_integer` (`dedup.max_windows_per_rule: 0`)
    - `test_rejects_unknown_key` (`dedup.windows_seconds`) → message contains `"dedup.windows_seconds"`
    - `test_rejects_missing_section` (no `correlation`)
    - `test_rejects_levels_not_starting_at_zero` (LOW: 5), `test_rejects_levels_not_increasing` (HIGH: 20 equal to MEDIUM), `test_rejects_unknown_level_name` (`EXTREME`)
    - `test_rejects_unknown_severity` in `alert_severities`
    - `test_rejects_duplicate_kill_chain_stage`
    - `test_missing_file_raises_config_error`
- [ ] **Step 2:** Run `.venv\Scripts\python -m pytest tests/unit -v` → the new tests FAIL with import errors.
- [ ] **Step 3:** Implement `engine/yaml_utils.py`, then `engine/config.py`, then write `config/threatlens.yaml`.
- [ ] **Step 4:** Run `.venv\Scripts\python -m pytest -v` → all tests PASS.

### Task 4: Session wrap-up

- [ ] **Step 1:** Run the full suite once more: `.venv\Scripts\python -m pytest` → all pass, 0 failures.
- [ ] **Step 2:** `git status` shows no `.venv/`, `__pycache__/` or `*.egg-info/`.
- [ ] **Step 3:** Commit:

```bash
git add .
git commit -m "feat(engine): project skeleton, normalized event model and validated config"
```

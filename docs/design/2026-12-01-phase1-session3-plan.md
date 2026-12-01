# ThreatLens Phase 1 · Session 3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Load and validate `scenario.yaml`, parse traditional-syslog `auth.log` (sshd) strictly, and parse every source of a scenario in one call.

**Architecture:**
- `load_scenario` lives in `engine/config.py`. It is configuration loading, and it reuses that module's strict validation helpers, so no new module is needed.
- `AuthLogParser` plugs into the existing `parse_log_lines` loop from Session 2. It is stateful, because the year rolls over when the month goes backwards, so there is one instance per file.
- `parse_scenario_sources` dispatches each source to the right parser and merges the results.

**Tech Stack:** Python 3.11 standard library (`zoneinfo`, with the `tzdata` package on Windows).

**Spec:** `docs/design/2026-12-01-threatlens-v1-design.md` §6.2 (auth.log), §6.6 (scenario.yaml, path validation).

## Global Constraints

- Same as Sessions 1–2. No new dependencies.
- Year and timezone come only from `scenario.yaml`; nothing is guessed.
- `auth_invalid_user` events are separate from `auth_failure`, so TL-002 never double-counts.

## Review Focus

1. A log that crosses New Year (`Dec 31` → `Jan  1`) must move to the next year, also when the December line is a skipped CRON line. → `test_year_rolls_over_after_december`, `test_skipped_lines_count_for_rollover`
2. sshd writes both `Invalid user admin from …` and `Failed password for invalid user admin from …` for one attempt. They must become two different event types. → `test_invalid_user_line`, `test_failed_password_for_invalid_user`
3. A line from another host inside the file must not be attributed to the configured target. → `hostname_mismatch` case
4. A `scenario.yaml` `file:` entry like `../../secret.log` or an absolute path must be refused. → `test_rejects_unsafe_file_names`
5. A timezone value used as a path trick (`../../etc/passwd`) or an unknown zone must be refused. → `test_rejects_bad_timezone`

---

### Task 1: Scenario configuration

**Files:**
- Modify: `engine/config.py`
- Test: `tests/unit/test_scenario_config.py`

**Interfaces:**
- Consumes: `LogSource` from models; existing helpers in `config.py`.
- Produces:
  - `SCENARIO_FILE_NAME = "scenario.yaml"`
  - `@dataclass(frozen=True, slots=True) class SourceSpec`: `file: str`, `log_source: LogSource`, `target: str`
  - `@dataclass(frozen=True, slots=True) class ScenarioConfig`: `scenario_id: str`, `title: str`, `description: str | None`, `year: int`, `timezone: str`, `sources: tuple[SourceSpec, ...]`, `directory: Path`
  - `def load_scenario(directory: Path) -> ScenarioConfig`, which raises `ConfigError` on any problem.
- Rules:
  - Keys are `scenario_id`, `title`, `year`, `timezone` and `sources`; `description` is optional.
  - `scenario_id` matches `[a-z0-9][a-z0-9_]{0,63}` and must equal the folder name.
  - `year` is an int (not a bool) in 1970–9999.
  - `timezone` must load with `zoneinfo.ZoneInfo`.
  - `sources` is a non-empty list of `{file, log_source, target}`.
  - `file` matches `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, contains no `..`, and appears only once.
  - `target` matches `[A-Za-z0-9][A-Za-z0-9.-]{0,252}`.

- [ ] Tests first, run → FAIL, implement, run → PASS.

### Task 2: auth.log parser and scenario-wide parsing

**Files:**
- Modify: `engine/parsers.py`
- Create: `tests/fixtures/auth_sample.log`
- Test: `tests/unit/test_auth_parser.py`

**Interfaces:**
- Consumes: Session 2 loop and types; `ScenarioConfig`, `SourceSpec`, `LimitsConfig`.
- Produces:
  - `class AuthLogParser`: `__init__(self, context: SourceContext, year: int, timezone_name: str)`; `parse_line(...)` per `LineParser`
  - `def parse_auth_file(path: Path, context: SourceContext, year: int, timezone_name: str, limits: LimitsConfig) -> ParseResult`
  - `def parse_scenario_sources(scenario: ScenarioConfig, limits: LimitsConfig) -> ParseResult`: results are concatenated in `sources` order.
- Order of checks per line, each with its reason code:
  1. Syslog header (`invalid_format`).
  2. Timestamp, with year rollover when the month decreases (`invalid_timestamp`).
  3. Hostname equals target (`hostname_mismatch`).
  4. A program other than `sshd` is skipped (`unsupported_message`).
  5. An sshd message starting with `Failed password for `, `Accepted ` or `Invalid user ` must fully match its pattern (`invalid_auth_message`); any other sshd message is skipped (`unsupported_message`).
  6. IP (`invalid_ip`).
- Patterns:
  - `Failed password for [invalid user ]<user> from <ip> port <1-65535> ssh2`
  - `Accepted (password|publickey) for <user> from <ip> port <n> ssh2[: <key info>]`
  - `Invalid user <user> from <ip>[ port <n>]`

- [ ] Tests first, run → FAIL, implement, run → PASS.

### Task 3: Wrap-up

- [ ] Update design §6.2 and D8 with these rules. Full suite passes. Commit `feat(engine): strict auth.log parser and scenario configuration`.

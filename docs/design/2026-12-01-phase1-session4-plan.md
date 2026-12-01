# ThreatLens Phase 1 · Session 4 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The four detection rules as YAML files, and a loader that validates them strictly and returns typed, compiled rules plus a deterministic ruleset version.

**Architecture:** Rule types (`DetectionRule`, `Matcher`, `Aggregation`, `RuleSet`) go in `engine/models.py`, because the detector, risk engine and exporter all use them. `engine/rule_loader.py` reads `rules/*.yaml` (one rule per file), validates every field, compiles regexes after a safety check, and keeps the exact file text and its SHA-256 as the rule snapshot that findings will carry. The loader never runs detection.

**Tech Stack:** Python 3.11 standard library (`re`, `re._parser` for regex structure checks); the strict YAML loader from Session 1.

**Spec:** design §5 D5–D6, §6.3; brief §7.

## Global Constraints

- YAML only through `load_yaml_strict` (SafeLoader, no duplicate keys).
- Regex safety: pattern length ≤ `limits.max_rule_pattern_length`; no nested unbounded quantifiers; no backreferences.
- `attack_stage` ∈ `correlation.kill_chain_order` or `null`.
- `mitre_note` is required whenever `mitre_tactic` or `mitre_technique` is `null`.
- No rule claims full coverage; each rule has `description`, `rationale`, `limitations`, `false_positives`.

## Review Focus

1. A catastrophic regex added to a rule later (`(a+)+`, `(\s+select)+`): it must be refused at load time, not discovered as a hang. → `test_nested_quantifiers_rejected`
2. A typo in a matcher field name (`url` instead of `path`): the rule would silently never match, so it must be refused. → `field` cases
3. A field that does not exist for the rule's log source (an auth rule matching `path`, which is always `null` there): same silent-miss problem. → `not available` case
4. Benign URLs that contain SQL-looking words (`/union-select-shoes`, `?q=how+to+sleep+better`) must not match TL-003. → `test_tl003_patterns_ignore_benign_text`
5. Two files with the same rule ID: findings would become ambiguous. → `test_duplicate_rule_ids_rejected`

---

### Task 1: Rule model and loader

**Files:**
- Modify: `engine/models.py`
- Create: `engine/rule_loader.py`
- Test: `tests/unit/test_rule_loader.py`

**Interfaces:**
- Produces (models):
  - `class MatchOperator(StrEnum)`: `EQUALS="equals"`, `CONTAINS="contains"`, `REGEX="regex"`, `STARTSWITH="startswith"`, `ENDSWITH="endswith"`
  - `class MatchCondition(StrEnum)`: `ANY="any"`, `ALL="all"`
  - `Matcher(field: str, operator: MatchOperator, values: tuple[str, ...], case_sensitive: bool, patterns: tuple[re.Pattern[str], ...])`; `patterns` is non-empty only for `REGEX`.
  - `Aggregation(group_by: str, count: int, timeframe_seconds: int)`
  - `DetectionRule(rule_id, title, severity: Severity, risk_points: int, log_source: LogSource, mitre_tactic: str | None, mitre_technique: str | None, mitre_note: str | None, attack_stage: str | None, description, rationale, limitations, false_positives: tuple[str, ...], condition: MatchCondition, matchers: tuple[Matcher, ...], aggregation: Aggregation | None, source_file: str, source_text: str, source_sha256: str)`
  - `RuleSet(rules: tuple[DetectionRule, ...], version: str)`, with rules sorted by `rule_id`.
- Produces (rule_loader):
  - `DEFAULT_RULES_DIR: Path` = `<repo>/rules`
  - `class RuleValidationError(ValueError)`: messages are prefixed with the rule file path.
  - `def load_rules(rules_dir: Path, config: ThreatLensConfig) -> RuleSet`
  - `def check_regex_safety(pattern: str) -> None`: raises `ValueError` for nested unbounded quantifiers or backreferences.
- Rules:
  - `id` matches `TL-\d{3}`; `risk_points` is 1–100.
  - `mitre_tactic` matches `TA\d{4}`; `mitre_technique` matches `T\d{4}(\.\d{3})?`; a technique requires a tactic.
  - `group_by` must be `source_ip` (findings belong to one actor); `count` ≥ 2; `timeframe_seconds` ≥ 1.
  - Matcher fields per source:
    - nginx: `event_type`, `source_ip`, `target`, `method`, `path`, `query`, `decoded_target`, `status_code`, `user_agent`, `username`
    - auth: `event_type`, `source_ip`, `target`, `username`
  - Only `*.yaml` files are read, in name order; at least one is required.
  - `version` = `rs-` + the first 12 hex characters of SHA-256 over `"<file name>\x1f<file sha256>\n"` for each file, in name order.

- [ ] Tests first (all cases from the Review Focus, plus every required field, enum and format), run → FAIL, implement, run → PASS.

### Task 2: The four rules

**Files:**
- Create: `rules/reconnaissance.yaml` (TL-001), `rules/brute_force.yaml` (TL-002), `rules/sql_injection.yaml` (TL-003), `rules/suspicious_user_agent.yaml` (TL-004)
- Test: `tests/unit/test_rule_loader.py` (`test_shipped_rules_load`, TL-003 example tests)

- Values exactly as design §6.3:
  - TL-001 matches `startswith` on `decoded_target`, so `/%61dmin` is caught.
  - TL-003 regexes run on `decoded_target`.
  - TL-004 has `null` tactic, technique and stage, plus a `mitre_note`.

- [ ] Tests first, run → FAIL, write rules, run → PASS.

### Task 3: Wrap-up

- [ ] Update design §6.3 with the validation rules. Full suite passes. Commit `feat(engine): YAML detection rules and strict rule loader`.

"""Unit tests for engine.rule_loader: loading, validating and compiling YAML detection rules."""

import re
from pathlib import Path

import pytest

from engine.config import load_config
from engine.models import Aggregation, LogSource, MatchCondition, MatchOperator, Severity, sha256_hex
from engine.rule_loader import DEFAULT_RULES_DIR, RuleValidationError, check_regex_safety, load_rules

CONFIG = load_config()

BASE_RULE = """\
id: TL-901
title: Test rule
severity: MEDIUM
risk_points: 10
log_source: nginx
mitre_tactic: TA0043
mitre_technique: T1595
mitre_note: null
attack_stage: reconnaissance
description: Test description.
rationale: Test rationale.
limitations: Test limitations.
false_positives:
  - Test false positive.
detection:
  condition: any
  matchers:
    - field: path
      operator: startswith
      values: [/test]
"""


def _rules_dir(tmp_path: Path, files: dict[str, str]) -> Path:
    directory = tmp_path / "rules"
    directory.mkdir(parents=True)
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    return directory


def _load_variant(tmp_path: Path, old: str, new: str):
    assert old in BASE_RULE, f"test setup error: {old!r} not in BASE_RULE"
    return load_rules(_rules_dir(tmp_path, {"test.yaml": BASE_RULE.replace(old, new)}), CONFIG)


# --------------------------------------------------------------------------- shipped rules


def test_shipped_rules_load():
    ruleset = load_rules(DEFAULT_RULES_DIR, CONFIG)
    summary = [
        (r.rule_id, r.severity, r.risk_points, r.log_source, r.mitre_tactic, r.mitre_technique, r.attack_stage)
        for r in ruleset.rules
    ]
    assert summary == [
        ("TL-001", Severity.LOW, 5, LogSource.NGINX, "TA0043", "T1595", "reconnaissance"),
        ("TL-002", Severity.HIGH, 15, LogSource.AUTH, "TA0006", "T1110", "initial_access"),
        ("TL-003", Severity.HIGH, 30, LogSource.NGINX, "TA0001", "T1190", "exploitation"),
        ("TL-004", Severity.MEDIUM, 10, LogSource.NGINX, None, None, None),
    ]
    by_id = {rule.rule_id: rule for rule in ruleset.rules}
    assert by_id["TL-004"].mitre_note
    assert by_id["TL-002"].aggregation == Aggregation(group_by="source_ip", count=5, timeframe_seconds=300)
    assert all(rule.aggregation is None for rid, rule in by_id.items() if rid != "TL-002")
    for rule in ruleset.rules:
        assert rule.description and rule.rationale and rule.limitations and rule.false_positives
        assert rule.source_sha256 == sha256_hex((DEFAULT_RULES_DIR / rule.source_file).read_bytes())
        assert rule.source_text == (DEFAULT_RULES_DIR / rule.source_file).read_bytes().decode("utf-8")
    assert re.fullmatch(r"rs-[0-9a-f]{12}", ruleset.version)


def test_shipped_rule_matchers():
    by_id = {rule.rule_id: rule for rule in load_rules(DEFAULT_RULES_DIR, CONFIG).rules}
    recon = by_id["TL-001"].matchers[0]
    assert (recon.field, recon.operator) == ("decoded_target", MatchOperator.STARTSWITH)
    assert set(recon.values) >= {"/admin", "/backup", "/wp-login", "/phpmyadmin", "/.env"}
    brute = by_id["TL-002"].matchers[0]
    assert (brute.field, brute.operator, brute.values) == ("event_type", MatchOperator.EQUALS, ("auth_failure",))
    agent = by_id["TL-004"].matchers[0]
    assert (agent.field, agent.operator) == ("user_agent", MatchOperator.CONTAINS)
    assert set(agent.values) == {"sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster"}


def _tl003_patterns():
    rule = next(r for r in load_rules(DEFAULT_RULES_DIR, CONFIG).rules if r.rule_id == "TL-003")
    assert rule.matchers[0].field == "decoded_target"
    return [pattern for matcher in rule.matchers for pattern in matcher.patterns]


@pytest.mark.parametrize("text", [
    "/search?q=1' UNION SELECT password FROM users--",
    "/item?id=1 union all select null,null",
    "/login?user=admin' OR '1'='1",
    "/login?user=x' or 1=1--",
    "/item?id=1 AND SLEEP(5)",
    "/item?id=1;select pg_sleep(3)",
    "/item?id=1 and benchmark(5000000,md5(1))",
    "/item?id=1 union select table_name from information_schema.tables",
])
def test_tl003_patterns_match_attack_examples(text):
    assert any(pattern.search(text) for pattern in _tl003_patterns())


@pytest.mark.parametrize("text", [
    "/products/union-select-shoes",
    "/search?q=how to sleep better",
    "/blog/benchmarking-databases",
    "/search?q=cats or dogs",
    "/docs/information-schema-overview",
    "/login?user=alice",
])
def test_tl003_patterns_ignore_benign_text(text):
    assert not any(pattern.search(text) for pattern in _tl003_patterns())


def test_regex_case_insensitive_by_default():
    for pattern in _tl003_patterns():
        assert pattern.flags & re.IGNORECASE


def test_case_sensitive_matcher_compiles_without_ignorecase(tmp_path):
    text = BASE_RULE.replace("operator: startswith\n      values: [/test]",
                             "operator: regex\n      values: ['^/Test$']\n      case_sensitive: true")
    rule = load_rules(_rules_dir(tmp_path, {"test.yaml": text}), CONFIG).rules[0]
    matcher = rule.matchers[0]
    assert matcher.case_sensitive is True
    assert not matcher.patterns[0].flags & re.IGNORECASE


def test_non_regex_matcher_has_no_patterns(tmp_path):
    rule = load_rules(_rules_dir(tmp_path, {"test.yaml": BASE_RULE}), CONFIG).rules[0]
    assert rule.matchers[0].patterns == ()
    assert rule.matchers[0].case_sensitive is False
    assert rule.condition is MatchCondition.ANY


# --------------------------------------------------------------------------- ruleset


def test_ruleset_version_is_deterministic_and_tracks_changes(tmp_path):
    first = load_rules(_rules_dir(tmp_path / "a", {"test.yaml": BASE_RULE}), CONFIG)
    second = load_rules(_rules_dir(tmp_path / "b", {"test.yaml": BASE_RULE}), CONFIG)
    changed = load_rules(_rules_dir(tmp_path / "c", {"test.yaml": BASE_RULE.replace("Test rule", "Changed")}), CONFIG)
    assert first.version == second.version
    assert first.version != changed.version


def test_rules_sorted_by_id(tmp_path):
    files = {"a.yaml": BASE_RULE.replace("TL-901", "TL-903"), "b.yaml": BASE_RULE.replace("TL-901", "TL-902")}
    ruleset = load_rules(_rules_dir(tmp_path, files), CONFIG)
    assert [rule.rule_id for rule in ruleset.rules] == ["TL-902", "TL-903"]


def test_only_yaml_extension_is_read(tmp_path):
    files = {"test.yaml": BASE_RULE, "notes.txt": "not a rule", "old.yml": "not: read"}
    assert len(load_rules(_rules_dir(tmp_path, files), CONFIG).rules) == 1


def test_duplicate_rule_ids_rejected(tmp_path):
    with pytest.raises(RuleValidationError, match="duplicate rule id 'TL-901'"):
        load_rules(_rules_dir(tmp_path, {"a.yaml": BASE_RULE, "b.yaml": BASE_RULE}), CONFIG)


def test_empty_rules_dir_rejected(tmp_path):
    with pytest.raises(RuleValidationError, match="no rule files"):
        load_rules(_rules_dir(tmp_path, {}), CONFIG)


def test_missing_rules_dir_rejected(tmp_path):
    with pytest.raises(RuleValidationError, match="not found"):
        load_rules(tmp_path / "missing", CONFIG)


# --------------------------------------------------------------------------- invalid YAML


@pytest.mark.parametrize(("text", "message"), [
    ("id: [TL-901", "invalid YAML"),
    (BASE_RULE + "id: TL-902\n", "duplicate key 'id'"),
    ("!!python/object/apply:os.system ['echo hi']", "invalid YAML"),
    ("- a list\n- not a rule\n", "mapping"),
])
def test_invalid_yaml_rejected(tmp_path, text, message):
    with pytest.raises(RuleValidationError, match=message) as error:
        load_rules(_rules_dir(tmp_path, {"bad.yaml": text}), CONFIG)
    assert "bad.yaml" in str(error.value)


# --------------------------------------------------------------------------- invalid fields


@pytest.mark.parametrize(("old", "new", "message"), [
    ("rationale: Test rationale.\n", "", "missing rule key: rationale"),
    ("title: Test rule", "title: Test rule\nauthor: someone", "unknown rule key: author"),
    ("id: TL-901", "id: RULE-1", "id"),
    ("severity: MEDIUM", "severity: SEVERE", "severity"),
    ("risk_points: 10", "risk_points: 0", "risk_points"),
    ("risk_points: 10", "risk_points: true", "risk_points"),
    ("risk_points: 10", "risk_points: 101", "risk_points"),
    ("log_source: nginx", "log_source: apache", "log_source"),
    ("mitre_tactic: TA0043", "mitre_tactic: TA43", "mitre_tactic"),
    ("mitre_technique: T1595", "mitre_technique: T15", "mitre_technique"),
    ("mitre_technique: T1595", "mitre_technique: null", "mitre_note"),
    ("mitre_tactic: TA0043", "mitre_tactic: null", "mitre_tactic"),
    ("attack_stage: reconnaissance", "attack_stage: lateral_movement", "attack_stage"),
    ("condition: any", "condition: most", "condition"),
    ("  - Test false positive.\n", "  []\n", "false_positives"),
    ("description: Test description.", "description: ''", "description"),
    ("field: path", "field: url", r"matchers\[0\]\.field"),
    ("operator: startswith", "operator: like", r"matchers\[0\]\.operator"),
    ("values: [/test]", "values: []", r"matchers\[0\]\.values"),
    ("values: [/test]", "values: [/test, '']", r"matchers\[0\]\.values"),
    ("values: [/test]", "values: [/test]\n      case_sensitive: 'yes'", r"matchers\[0\]\.case_sensitive"),
    ("operator: startswith\n      values: [/test]", "operator: regex\n      values: ['(']", "invalid regex"),
    ("operator: startswith\n      values: [/test]", "operator: regex\n      values: ['(a+)+']", "nested"),
    ("operator: startswith\n      values: [/test]", "operator: regex\n      values: ['(a)\\1']", "backreference"),
    ("values: [/test]", "values: [" + "a" * 513 + "]", "longer than 512"),
])
def test_invalid_rule_fields_rejected(tmp_path, old, new, message):
    with pytest.raises(RuleValidationError, match=message):
        _load_variant(tmp_path, old, new)


def test_empty_matchers_rejected(tmp_path):
    text = BASE_RULE.split("  matchers:")[0] + "  matchers: []\n"
    with pytest.raises(RuleValidationError, match="matchers"):
        load_rules(_rules_dir(tmp_path, {"test.yaml": text}), CONFIG)


def test_field_not_available_for_log_source(tmp_path):
    text = BASE_RULE.replace("log_source: nginx", "log_source: auth")
    with pytest.raises(RuleValidationError, match="not available for log_source 'auth'"):
        load_rules(_rules_dir(tmp_path, {"test.yaml": text}), CONFIG)


@pytest.mark.parametrize(("aggregation", "message"), [
    ("  group_by: source_ip\n  count: 1\n  timeframe_seconds: 300\n", r"aggregation\.count"),
    ("  group_by: username\n  count: 5\n  timeframe_seconds: 300\n", r"aggregation\.group_by"),
    ("  group_by: source_ip\n  count: 5\n  timeframe_seconds: 0\n", r"aggregation\.timeframe_seconds"),
    ("  group_by: source_ip\n  count: 5\n", r"aggregation\.timeframe_seconds"),
])
def test_invalid_aggregation_rejected(tmp_path, aggregation, message):
    text = BASE_RULE + "aggregation:\n" + aggregation
    with pytest.raises(RuleValidationError, match=message):
        load_rules(_rules_dir(tmp_path, {"test.yaml": text}), CONFIG)


# --------------------------------------------------------------------------- regex safety


@pytest.mark.parametrize("pattern", [
    r"\bunion\s+(?:all\s+)?select\b",
    r"a+b+",
    r"(ab)+",
    r"[a-z]+\d*",
    r"(?:abc){2,5}",
    r"\b(?:pg_)?sleep\s*\(\s*\d",
])
def test_safe_patterns_accepted(pattern):
    check_regex_safety(pattern)


@pytest.mark.parametrize("pattern", [
    r"(a+)+",
    r"(a*)*",
    r"(?:\s+select)+",
    r"((ab)*c)+",
    r"(a|b+)+",
    r"(?:x(?:y+))*",
    r"(?=(a+))+",
])
def test_nested_quantifiers_rejected(pattern):
    with pytest.raises(ValueError, match="nested"):
        check_regex_safety(pattern)


def test_backreference_rejected():
    with pytest.raises(ValueError, match="backreference"):
        check_regex_safety(r"(a)\1")


# --------------------------------------------------------------------------- payload evidence (decision D9)


def test_only_tl003_provides_payload_evidence():
    by_id = {rule.rule_id: rule for rule in load_rules(DEFAULT_RULES_DIR, CONFIG).rules}
    assert {rule_id: rule.payload_evidence for rule_id, rule in by_id.items()} == {
        "TL-001": False, "TL-002": False, "TL-003": True, "TL-004": False,
    }


def test_payload_evidence_defaults_to_false_and_can_be_set(tmp_path):
    assert load_rules(_rules_dir(tmp_path / "a", {"test.yaml": BASE_RULE}), CONFIG).rules[0].payload_evidence is False
    flagged = load_rules(_rules_dir(tmp_path / "b", {"test.yaml": BASE_RULE + "payload_evidence: true\n"}), CONFIG)
    assert flagged.rules[0].payload_evidence is True


def test_payload_evidence_must_be_boolean(tmp_path):
    with pytest.raises(RuleValidationError, match="payload_evidence"):
        load_rules(_rules_dir(tmp_path, {"test.yaml": BASE_RULE + "payload_evidence: 'yes'\n"}), CONFIG)


def test_payload_evidence_only_for_nginx_rules(tmp_path):
    text = (BASE_RULE.replace("log_source: nginx", "log_source: auth").replace("field: path", "field: username")
            + "payload_evidence: true\n")
    with pytest.raises(RuleValidationError, match="payload_evidence"):
        load_rules(_rules_dir(tmp_path, {"test.yaml": text}), CONFIG)


# --------------------------------------------------------------------------- remaining validation branches (Phase 2 coverage review)


def test_title_length_limit(tmp_path):
    with pytest.raises(RuleValidationError, match="title must be at most 200"):
        _load_variant(tmp_path, "title: Test rule", "title: " + "x" * 201)


def test_nested_quantifier_inside_atomic_group_rejected():
    with pytest.raises(ValueError, match="nested"):
        check_regex_safety(r"(?:(?>a+))+")


def test_rule_file_that_is_not_utf8(tmp_path):
    directory = _rules_dir(tmp_path, {})
    (directory / "bad.yaml").write_bytes(BASE_RULE.encode("utf-8") + b"# caf\xe9\n")
    with pytest.raises(RuleValidationError, match="not valid UTF-8"):
        load_rules(directory, CONFIG)


def test_oversized_rule_file(tmp_path):
    directory = _rules_dir(tmp_path, {})
    (directory / "big.yaml").write_bytes(BASE_RULE.encode("utf-8") + b"#" * (64 * 1024))
    with pytest.raises(RuleValidationError, match="larger than"):
        load_rules(directory, CONFIG)

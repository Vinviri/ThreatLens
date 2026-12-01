"""Unit tests for engine.config: loading and validating config/threatlens.yaml."""

from pathlib import Path

import pytest

from engine.config import ConfigError, load_config
from engine.models import ConfidenceLevel, RiskLevel, Severity

VALID_CONFIG = """\
limits:
  max_file_size_bytes: 52428800
  max_line_length: 8192
  max_rule_pattern_length: 512
dedup:
  window_seconds: 300
  max_windows_per_rule: 3
risk:
  levels: {LOW: 0, MEDIUM: 20, HIGH: 40, CRITICAL: 60}
  alert_escalation_score: 60
  alert_severities: [HIGH, CRITICAL]
correlation:
  window_seconds: 600
  campaign_threshold: 60
  weights: {same_target: 20, temporal_proximity: 15, kill_chain_handoff: 35, shared_payload_signature: 40}
  confidence_levels: {WEAK: 0, POSSIBLE: 30, STRONG: 60, HIGH: 80}
  kill_chain_order: [reconnaissance, initial_access, exploitation]
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "threatlens.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _load_variant(tmp_path: Path, old: str, new: str):
    """Load VALID_CONFIG with one exact substring replaced."""
    assert old in VALID_CONFIG, f"test setup error: {old!r} not in VALID_CONFIG"
    return load_config(_write(tmp_path, VALID_CONFIG.replace(old, new)))


def test_shipped_config_matches_design():
    config = load_config()
    assert config.limits.max_file_size_bytes == 52428800
    assert config.limits.max_line_length == 8192
    assert config.limits.max_rule_pattern_length == 512
    assert config.dedup.window_seconds == 300
    assert config.dedup.max_windows_per_rule == 3
    assert config.risk.levels == (
        (RiskLevel.LOW, 0),
        (RiskLevel.MEDIUM, 20),
        (RiskLevel.HIGH, 40),
        (RiskLevel.CRITICAL, 60),
    )
    assert config.risk.alert_escalation_score == 60
    assert config.risk.alert_severities == frozenset({Severity.HIGH, Severity.CRITICAL})
    assert config.correlation.window_seconds == 600
    assert config.correlation.campaign_threshold == 60
    weights = config.correlation.weights
    assert (weights.same_target, weights.temporal_proximity, weights.kill_chain_handoff,
            weights.shared_payload_signature) == (20, 15, 35, 40)
    assert config.correlation.confidence_levels == (
        (ConfidenceLevel.WEAK, 0),
        (ConfidenceLevel.POSSIBLE, 30),
        (ConfidenceLevel.STRONG, 60),
        (ConfidenceLevel.HIGH, 80),
    )
    assert config.correlation.kill_chain_order == ("reconnaissance", "initial_access", "exploitation")


def test_valid_config_from_file(tmp_path):
    config = load_config(_write(tmp_path, VALID_CONFIG))
    assert config.dedup.window_seconds == 300


def test_levels_are_sorted_by_minimum_score(tmp_path):
    shuffled = "levels: {CRITICAL: 60, LOW: 0, HIGH: 40, MEDIUM: 20}"
    config = _load_variant(tmp_path, "levels: {LOW: 0, MEDIUM: 20, HIGH: 40, CRITICAL: 60}", shuffled)
    assert [level for level, _ in config.risk.levels] == [
        RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL,
    ]


def test_rejects_boolean_for_integer(tmp_path):
    # YAML 'true' becomes Python True, and True == 1. It must not pass as a window.
    with pytest.raises(ConfigError, match=r"dedup\.window_seconds"):
        _load_variant(tmp_path, "window_seconds: 300", "window_seconds: true")


def test_rejects_non_positive_integer(tmp_path):
    with pytest.raises(ConfigError, match=r"dedup\.max_windows_per_rule"):
        _load_variant(tmp_path, "max_windows_per_rule: 3", "max_windows_per_rule: 0")


def test_rejects_string_for_integer(tmp_path):
    with pytest.raises(ConfigError, match=r"correlation\.campaign_threshold"):
        _load_variant(tmp_path, "campaign_threshold: 60", 'campaign_threshold: "60"')


def test_rejects_unknown_key(tmp_path):
    with pytest.raises(ConfigError, match=r"dedup\.windows_seconds"):
        _load_variant(tmp_path, "window_seconds: 300", "windows_seconds: 300")


def test_rejects_unknown_weight(tmp_path):
    with pytest.raises(ConfigError, match=r"correlation\.weights\.same_user_agent"):
        _load_variant(tmp_path, "same_target: 20", "same_target: 20, same_user_agent: 10")


def test_rejects_missing_section(tmp_path):
    text = VALID_CONFIG.split("correlation:")[0]
    with pytest.raises(ConfigError, match="correlation"):
        load_config(_write(tmp_path, text))


def test_rejects_levels_not_starting_at_zero(tmp_path):
    with pytest.raises(ConfigError, match=r"risk\.levels"):
        _load_variant(tmp_path, "LOW: 0, MEDIUM: 20", "LOW: 5, MEDIUM: 20")


def test_rejects_levels_not_increasing(tmp_path):
    with pytest.raises(ConfigError, match=r"risk\.levels"):
        _load_variant(tmp_path, "HIGH: 40, CRITICAL", "HIGH: 20, CRITICAL")


def test_rejects_unknown_level_name(tmp_path):
    with pytest.raises(ConfigError, match=r"risk\.levels"):
        _load_variant(tmp_path, "CRITICAL: 60}", "EXTREME: 60}")


def test_rejects_unknown_confidence_level(tmp_path):
    with pytest.raises(ConfigError, match=r"correlation\.confidence_levels"):
        _load_variant(tmp_path, "STRONG: 60", "CERTAIN: 60")


def test_rejects_unknown_severity(tmp_path):
    with pytest.raises(ConfigError, match=r"risk\.alert_severities"):
        _load_variant(tmp_path, "[HIGH, CRITICAL]", "[HIGH, SEVERE]")


def test_rejects_duplicate_kill_chain_stage(tmp_path):
    with pytest.raises(ConfigError, match=r"correlation\.kill_chain_order"):
        _load_variant(tmp_path, "[reconnaissance, initial_access, exploitation]",
                      "[reconnaissance, reconnaissance, exploitation]")


def test_rejects_invalid_kill_chain_stage_name(tmp_path):
    with pytest.raises(ConfigError, match=r"correlation\.kill_chain_order"):
        _load_variant(tmp_path, "initial_access, exploitation]", "Initial Access, exploitation]")


def test_duplicate_key_reported_as_config_error(tmp_path):
    with pytest.raises(ConfigError, match="window_seconds"):
        _load_variant(tmp_path, "window_seconds: 300", "window_seconds: 300\n  window_seconds: 600")


def test_missing_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "does_not_exist.yaml")


def test_top_level_must_be_mapping(tmp_path):
    with pytest.raises(ConfigError, match="mapping"):
        load_config(_write(tmp_path, "- just\n- a list\n"))


# --------------------------------------------------------------------------- remaining validation branches (Phase 2 coverage review)


@pytest.mark.parametrize(("old", "new", "message"), [
    ("campaign_threshold: 60", "campaign_threshold: 101", "at most 100"),
    ("same_target: 20", "same_target: -5", r"correlation\.weights\.same_target must be a non-negative"),
    ("levels: {LOW: 0, MEDIUM: 20, HIGH: 40, CRITICAL: 60}", "levels: {LOW: 0, HIGH: 40, CRITICAL: 60}", "missing level 'MEDIUM'"),
    ("STRONG: 60, HIGH: 80", "STRONG: 60, HIGH: 120", "must not exceed 100"),
    ("alert_severities: [HIGH, CRITICAL]", "alert_severities: HIGH", "must be a list"),
    ("alert_severities: [HIGH, CRITICAL]", "alert_severities: [HIGH, HIGH]", "duplicates"),
    ("kill_chain_order: [reconnaissance, initial_access, exploitation]", "kill_chain_order: []", "non-empty list"),
])
def test_rejects_remaining_invalid_values(tmp_path, old, new, message):
    with pytest.raises(ConfigError, match=message):
        _load_variant(tmp_path, old, new)


def test_rejects_config_that_is_not_utf8(tmp_path):
    path = tmp_path / "threatlens.yaml"
    path.write_bytes(VALID_CONFIG.encode("utf-8") + b"# caf\xe9\n")
    with pytest.raises(ConfigError, match="not valid UTF-8"):
        load_config(path)


def test_rejects_oversized_config(tmp_path):
    path = tmp_path / "threatlens.yaml"
    path.write_bytes(VALID_CONFIG.encode("utf-8") + b"#" * (1024 * 1024))
    with pytest.raises(ConfigError, match="larger than"):
        load_config(path)

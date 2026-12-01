"""Engine configuration: every threshold, window, weight and limit in one place.

``load_config`` reads ``config/threatlens.yaml`` and returns typed, immutable
dataclasses. Validation is strict: unknown keys, missing keys, wrong types and
inconsistent level tables are reported with the dotted path of the bad value,
for example ``dedup.window_seconds must be a positive integer``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeVar

from engine.models import ConfidenceLevel, RiskLevel, Severity
from engine.yaml_utils import YamlLoadError, load_yaml_strict

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "threatlens.yaml"

# Limit on the configuration file itself (it cannot be configured by the file it limits).
_MAX_CONFIG_FILE_BYTES = 1024 * 1024
_MAX_CORRELATION_SCORE = 100
_STAGE_NAME_PATTERN = re.compile(r"[a-z][a-z_]*")

_LevelEnum = TypeVar("_LevelEnum", bound=StrEnum)


class ConfigError(ValueError):
    """Raised when the configuration file is missing or invalid."""


@dataclass(frozen=True, slots=True)
class LimitsConfig:
    """Input limits that protect the engine from oversized or hostile input."""

    max_file_size_bytes: int
    max_line_length: int
    max_rule_pattern_length: int


@dataclass(frozen=True, slots=True)
class DedupConfig:
    """Deduplication window and the cap on repeated windows per (actor, rule)."""

    window_seconds: int
    max_windows_per_rule: int


@dataclass(frozen=True, slots=True)
class RiskConfig:
    """Risk level table (sorted by minimum score) and alert escalation rules."""

    levels: tuple[tuple[RiskLevel, int], ...]
    alert_escalation_score: int
    alert_severities: frozenset[Severity]


@dataclass(frozen=True, slots=True)
class CorrelationWeights:
    """Points each kind of correlation evidence adds to an actor-pair score."""

    same_target: int
    temporal_proximity: int
    kill_chain_handoff: int
    shared_payload_signature: int


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    """Campaign correlation window, threshold, weights, confidence table and stage order."""

    window_seconds: int
    campaign_threshold: int
    weights: CorrelationWeights
    confidence_levels: tuple[tuple[ConfidenceLevel, int], ...]
    kill_chain_order: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ThreatLensConfig:
    """Complete engine configuration."""

    limits: LimitsConfig
    dedup: DedupConfig
    risk: RiskConfig
    correlation: CorrelationConfig


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> ThreatLensConfig:
    """Load and validate the engine configuration from ``path``."""
    data = _read_yaml_file(path)
    root = _mapping(data, "config")
    _check_keys(root, "", {"limits", "dedup", "risk", "correlation"})
    return ThreatLensConfig(
        limits=_parse_limits(root["limits"]),
        dedup=_parse_dedup(root["dedup"]),
        risk=_parse_risk(root["risk"]),
        correlation=_parse_correlation(root["correlation"]),
    )


def _read_yaml_file(path: Path) -> object:
    try:
        size = path.stat().st_size
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from exc
    if size > _MAX_CONFIG_FILE_BYTES:
        raise ConfigError(f"config file {path} is larger than {_MAX_CONFIG_FILE_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"config file {path} is not valid UTF-8") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from exc
    try:
        return load_yaml_strict(text, str(path))
    except YamlLoadError as exc:
        raise ConfigError(str(exc)) from exc


def _parse_limits(value: object) -> LimitsConfig:
    section = _mapping(value, "limits")
    _check_keys(section, "limits", {"max_file_size_bytes", "max_line_length", "max_rule_pattern_length"})
    return LimitsConfig(
        max_file_size_bytes=_positive_int(section["max_file_size_bytes"], "limits.max_file_size_bytes"),
        max_line_length=_positive_int(section["max_line_length"], "limits.max_line_length"),
        max_rule_pattern_length=_positive_int(section["max_rule_pattern_length"], "limits.max_rule_pattern_length"),
    )


def _parse_dedup(value: object) -> DedupConfig:
    section = _mapping(value, "dedup")
    _check_keys(section, "dedup", {"window_seconds", "max_windows_per_rule"})
    return DedupConfig(
        window_seconds=_positive_int(section["window_seconds"], "dedup.window_seconds"),
        max_windows_per_rule=_positive_int(section["max_windows_per_rule"], "dedup.max_windows_per_rule"),
    )


def _parse_risk(value: object) -> RiskConfig:
    section = _mapping(value, "risk")
    _check_keys(section, "risk", {"levels", "alert_escalation_score", "alert_severities"})
    return RiskConfig(
        levels=_level_table(section["levels"], "risk.levels", RiskLevel, maximum=None),
        alert_escalation_score=_positive_int(section["alert_escalation_score"], "risk.alert_escalation_score"),
        alert_severities=_severity_set(section["alert_severities"], "risk.alert_severities"),
    )


def _parse_correlation(value: object) -> CorrelationConfig:
    section = _mapping(value, "correlation")
    _check_keys(
        section, "correlation",
        {"window_seconds", "campaign_threshold", "weights", "confidence_levels", "kill_chain_order"},
    )
    threshold = _positive_int(section["campaign_threshold"], "correlation.campaign_threshold")
    if threshold > _MAX_CORRELATION_SCORE:
        raise ConfigError(f"correlation.campaign_threshold must be at most {_MAX_CORRELATION_SCORE}")
    return CorrelationConfig(
        window_seconds=_positive_int(section["window_seconds"], "correlation.window_seconds"),
        campaign_threshold=threshold,
        weights=_parse_weights(section["weights"]),
        confidence_levels=_level_table(
            section["confidence_levels"], "correlation.confidence_levels", ConfidenceLevel,
            maximum=_MAX_CORRELATION_SCORE,
        ),
        kill_chain_order=_stage_order(section["kill_chain_order"], "correlation.kill_chain_order"),
    )


def _parse_weights(value: object) -> CorrelationWeights:
    path = "correlation.weights"
    section = _mapping(value, path)
    names = ("same_target", "temporal_proximity", "kill_chain_handoff", "shared_payload_signature")
    _check_keys(section, path, set(names))
    return CorrelationWeights(**{name: _non_negative_int(section[name], f"{path}.{name}") for name in names})


def _mapping(value: object, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{path} must be a mapping")
    return value


def _check_keys(section: dict[str, Any], path: str, expected: set[str]) -> None:
    prefix = f"{path}." if path else ""
    unknown = sorted(str(key) for key in section if key not in expected)
    if unknown:
        raise ConfigError(f"unknown config key: {prefix}{unknown[0]}")
    missing = sorted(expected - section.keys())
    if missing:
        raise ConfigError(f"missing config key: {prefix}{missing[0]}")


def _is_int(value: object) -> bool:
    # bool is a subclass of int in Python; YAML 'true' must not pass as 1.
    return isinstance(value, int) and not isinstance(value, bool)


def _positive_int(value: object, path: str) -> int:
    if not _is_int(value) or value < 1:
        raise ConfigError(f"{path} must be a positive integer")
    return value


def _non_negative_int(value: object, path: str) -> int:
    if not _is_int(value) or value < 0:
        raise ConfigError(f"{path} must be a non-negative integer")
    return value


def _level_table(
    value: object, path: str, enum_cls: type[_LevelEnum], maximum: int | None,
) -> tuple[tuple[_LevelEnum, int], ...]:
    """Validate a {LEVEL: minimum_score} table and return it sorted by minimum score.

    Every level of ``enum_cls`` must appear exactly once, the lowest minimum must be 0,
    and minimums must strictly increase, so every score maps to exactly one level.
    """
    table = _mapping(value, path)
    names = [member.value for member in enum_cls]
    unknown = sorted(str(key) for key in table if key not in names)
    if unknown:
        raise ConfigError(f"{path} has unknown level {unknown[0]!r}; expected {names}")
    missing = [name for name in names if name not in table]
    if missing:
        raise ConfigError(f"{path} is missing level {missing[0]!r}")
    entries = sorted(
        ((enum_cls(name), _non_negative_int(table[name], f"{path}.{name}")) for name in names),
        key=lambda entry: entry[1],
    )
    if entries[0][1] != 0:
        raise ConfigError(f"{path} must start at 0 (lowest level is {entries[0][0].value}={entries[0][1]})")
    for (lower, low_min), (upper, up_min) in zip(entries, entries[1:]):
        if up_min <= low_min:
            raise ConfigError(f"{path} minimums must strictly increase ({lower.value}={low_min}, {upper.value}={up_min})")
    if maximum is not None and entries[-1][1] > maximum:
        raise ConfigError(f"{path} minimums must not exceed {maximum}")
    return tuple(entries)


def _severity_set(value: object, path: str) -> frozenset[Severity]:
    if not isinstance(value, list):
        raise ConfigError(f"{path} must be a list")
    allowed = [member.value for member in Severity]
    severities: list[Severity] = []
    for item in value:
        if item not in allowed:
            raise ConfigError(f"{path} has unknown severity {item!r}; expected {allowed}")
        severities.append(Severity(item))
    if len(set(severities)) != len(severities):
        raise ConfigError(f"{path} must not contain duplicates")
    return frozenset(severities)


def _stage_order(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{path} must be a non-empty list")
    for item in value:
        if not isinstance(item, str) or not _STAGE_NAME_PATTERN.fullmatch(item):
            raise ConfigError(f"{path} has invalid stage name {item!r}; use lowercase letters and underscores")
    if len(set(value)) != len(value):
        raise ConfigError(f"{path} must not contain duplicate stages")
    return tuple(value)

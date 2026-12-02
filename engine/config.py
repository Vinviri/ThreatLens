"""Configuration loading: engine settings and scenario descriptions.

- ``load_config`` reads ``config/threatlens.yaml``: every threshold, window, weight
  and limit the engine uses.
- ``load_scenario`` reads a scenario folder's ``scenario.yaml``: which log files the
  scenario has, their format and target, and the year and timezone that traditional
  syslog lines do not record.

Both return typed, immutable dataclasses. Validation is strict: unknown keys, missing
keys, wrong types and unsafe values are reported with the dotted path of the bad value,
for example ``dedup.window_seconds must be a positive integer``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise
from pathlib import Path
from typing import Any, TypeVar
from zoneinfo import ZoneInfo

from engine.models import ConfidenceLevel, LogSource, RiskLevel, Severity
from engine.yaml_utils import YamlLoadError, load_yaml_strict

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "threatlens.yaml"
SCENARIO_FILE_NAME = "scenario.yaml"

_SCENARIO_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_]{0,63}")
# A plain file name inside the scenario folder: no separators, no leading dot.
_SOURCE_FILE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# Names Windows maps to devices, with or without an extension (NUL, con.log, COM1, ...).
_WINDOWS_DEVICE_NAMES = re.compile(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?")
_TARGET_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_MIN_YEAR, _MAX_YEAR = 1970, 9999
_MAX_TITLE_LENGTH = 200
_MAX_DESCRIPTION_LENGTH = 2000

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


@dataclass(frozen=True, slots=True)
class SourceSpec:
    """One log file of a scenario: its file name, its format and the host it belongs to."""

    file: str
    log_source: LogSource
    target: str


@dataclass(frozen=True, slots=True)
class ScenarioConfig:
    """A scenario folder: its identity, the year and timezone for syslog lines, and its sources."""

    scenario_id: str
    title: str
    description: str | None
    year: int
    timezone: str
    sources: tuple[SourceSpec, ...]
    directory: Path


def classify_level(score: int, levels: tuple[tuple[_LevelEnum, int], ...]) -> _LevelEnum:
    """Return the highest level in a validated level table whose minimum is at most ``score``.

    Works for both ``risk.levels`` and ``correlation.confidence_levels``: the loader
    guarantees the table is sorted by minimum score and starts at 0.
    """
    level = levels[0][0]
    for candidate, minimum in levels:
        if score >= minimum:
            level = candidate
    return level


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


def load_scenario(directory: Path) -> ScenarioConfig:
    """Load and validate ``<directory>/scenario.yaml``.

    Error messages start with the path of the scenario file, because several
    scenarios are usually processed together.
    """
    path = directory / SCENARIO_FILE_NAME
    data = _read_yaml_file(path)  # its messages already name the file
    try:
        return _parse_scenario(data, directory)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def _parse_scenario(data: object, directory: Path) -> ScenarioConfig:
    root = _mapping(data, "scenario")
    _check_keys(root, "", {"scenario_id", "title", "year", "timezone", "sources"}, optional={"description"})

    scenario_id = _matching_string(root["scenario_id"], "scenario_id", _SCENARIO_ID_PATTERN,
                                   "lowercase letters, digits and underscores, at most 64 characters")
    folder_name = directory.resolve().name
    if scenario_id != folder_name:
        raise ConfigError(f"scenario_id {scenario_id!r} must equal the folder name {folder_name!r}")

    year = root["year"]
    if not _is_int(year) or not _MIN_YEAR <= year <= _MAX_YEAR:
        raise ConfigError(f"year must be an integer between {_MIN_YEAR} and {_MAX_YEAR}")

    return ScenarioConfig(
        scenario_id=scenario_id,
        title=_bounded_string(root["title"], "title", _MAX_TITLE_LENGTH),
        description=(None if root.get("description") is None
                     else _bounded_string(root["description"], "description", _MAX_DESCRIPTION_LENGTH)),
        year=year,
        timezone=_timezone_name(root["timezone"]),
        sources=_parse_sources(root["sources"]),
        directory=directory,
    )


def _parse_sources(value: object) -> tuple[SourceSpec, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError("sources must be a non-empty list")
    specs: list[SourceSpec] = []
    seen_files: set[str] = set()
    for index, item in enumerate(value):
        path = f"sources[{index}]"
        entry = _mapping(item, path)
        _check_keys(entry, path, {"file", "log_source", "target"})
        file_name = _source_file_name(entry["file"], f"{path}.file")
        # Compare case-insensitively: on Windows, Access.log and access.log are the same file.
        if file_name.lower() in seen_files:
            raise ConfigError(f"{path}.file {file_name!r} is listed more than once")
        seen_files.add(file_name.lower())
        log_source = entry["log_source"]
        allowed = [member.value for member in LogSource]
        if log_source not in allowed:
            raise ConfigError(f"{path}.log_source must be one of {allowed}")
        target = _matching_string(entry["target"], f"{path}.target", _TARGET_PATTERN,
                                  "a host name (letters, digits, dots and hyphens)")
        specs.append(SourceSpec(file=file_name, log_source=LogSource(log_source), target=target))
    return tuple(specs)


def _source_file_name(value: object, path: str) -> str:
    """Accept only a plain file name inside the scenario folder (no traversal, no devices)."""
    if (not isinstance(value, str) or not _SOURCE_FILE_PATTERN.fullmatch(value)
            or ".." in value or _WINDOWS_DEVICE_NAMES.fullmatch(value)):
        raise ConfigError(
            f"{path} must be a plain file name inside the scenario folder "
            f"(letters, digits, '.', '_', '-'; no path separators or '..'), got {value!r}"
        )
    return value


def _timezone_name(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError("timezone must be an IANA timezone name such as 'Asia/Jakarta'")
    try:
        ZoneInfo(value)
    except (KeyError, ValueError, OSError) as exc:  # ZoneInfoNotFoundError is a KeyError
        raise ConfigError(f"timezone {value!r} is not a known IANA timezone name") from exc
    return value


def _matching_string(value: object, path: str, pattern: re.Pattern[str], expected: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ConfigError(f"{path} must be {expected}, got {value!r}")
    return value


def _bounded_string(value: object, path: str, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ConfigError(f"{path} must be a non-empty string of at most {max_length} characters")
    return value


def _read_yaml_file(path: Path) -> object:
    try:
        size = path.stat().st_size
    except FileNotFoundError as exc:
        raise ConfigError(f"file not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    if size > _MAX_CONFIG_FILE_BYTES:
        raise ConfigError(f"{path} is larger than {_MAX_CONFIG_FILE_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{path} is not valid UTF-8") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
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


def _check_keys(
    section: dict[str, Any], path: str, expected: set[str], optional: set[str] | None = None,
) -> None:
    """Reject keys outside ``expected | optional`` and report the first missing ``expected`` key."""
    prefix = f"{path}." if path else ""
    allowed = expected | (optional or set())
    unknown = sorted(str(key) for key in section if key not in allowed)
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
    for (lower, low_min), (upper, up_min) in pairwise(entries):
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

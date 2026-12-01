"""Load, validate and compile YAML detection rules.

Each ``rules/*.yaml`` file holds exactly one rule. Loading is strict:

- YAML goes through the safe, duplicate-rejecting loader.
- Every key is checked; unknown keys are errors, so a typo cannot silently disable logic.
- Matcher fields must exist for the rule's log source (an auth rule cannot match ``path``,
  which is always null for auth events).
- Regexes are length-limited, checked for nested unbounded quantifiers and
  backreferences (the usual causes of catastrophic backtracking), then compiled.

The loader only builds rule objects. It never matches events; that is the detector's job.
"""

from __future__ import annotations

import re
import re._parser as _regex_parser  # CPython's regex parser, used only to inspect pattern structure
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeVar

from engine.config import ThreatLensConfig
from engine.models import (
    Aggregation,
    DetectionRule,
    LogSource,
    MatchCondition,
    Matcher,
    MatchOperator,
    RuleSet,
    Severity,
    sha256_hex,
)
from engine.yaml_utils import YamlLoadError, load_yaml_strict

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
RULE_FILE_SUFFIX = ".yaml"

_MAX_RULE_FILE_BYTES = 64 * 1024
_RULE_ID_PATTERN = re.compile(r"TL-\d{3}")
_TACTIC_PATTERN = re.compile(r"TA\d{4}")
_TECHNIQUE_PATTERN = re.compile(r"T\d{4}(?:\.\d{3})?")
_MIN_RISK_POINTS, _MAX_RISK_POINTS = 1, 100
_MAX_TITLE_LENGTH = 200
_MIN_AGGREGATION_COUNT = 2
# Findings belong to one actor, so v1 aggregates per source IP only.
_GROUP_BY_FIELDS = ("source_ip",)

_COMMON_FIELDS = frozenset({"event_type", "source_ip", "target", "username"})
FIELDS_BY_SOURCE: dict[LogSource, frozenset[str]] = {
    LogSource.NGINX: _COMMON_FIELDS | {"method", "path", "query", "decoded_target", "status_code", "user_agent"},
    LogSource.AUTH: _COMMON_FIELDS,
}
_ALL_FIELDS = sorted(set().union(*FIELDS_BY_SOURCE.values()))

_REQUIRED_RULE_KEYS = {
    "id", "title", "severity", "risk_points", "log_source", "mitre_tactic", "mitre_technique",
    "mitre_note", "attack_stage", "description", "rationale", "limitations", "false_positives", "detection",
}
_OPTIONAL_RULE_KEYS = {"aggregation", "payload_evidence"}

_REPEAT_OPS = (_regex_parser.MAX_REPEAT, _regex_parser.MIN_REPEAT, _regex_parser.POSSESSIVE_REPEAT)
_BACKREFERENCE_OPS = (_regex_parser.GROUPREF, _regex_parser.GROUPREF_EXISTS)

_EnumT = TypeVar("_EnumT", bound=StrEnum)


class RuleValidationError(ValueError):
    """Raised when a rule file or the rules directory is invalid. Messages start with the file path."""


class _FieldError(ValueError):
    """Internal: one invalid value inside a rule; wrapped with the file path by the caller."""


# --------------------------------------------------------------------------- loading


def load_rules(rules_dir: Path, config: ThreatLensConfig) -> RuleSet:
    """Load every ``*.yaml`` rule in ``rules_dir`` (in file-name order) and return a RuleSet.

    The RuleSet version is ``rs-`` plus 12 hex characters of a SHA-256 over each file's
    name and content hash, so any change to any rule file changes the version.
    """
    if not rules_dir.is_dir():
        raise RuleValidationError(f"rules directory not found: {rules_dir}")
    files = sorted(
        (path for path in rules_dir.iterdir() if path.is_file() and path.suffix == RULE_FILE_SUFFIX),
        key=lambda path: path.name,
    )
    if not files:
        raise RuleValidationError(f"no rule files (*{RULE_FILE_SUFFIX}) in {rules_dir}")

    rules: list[DetectionRule] = []
    file_of_rule: dict[str, str] = {}
    for path in files:
        rule = _load_rule_file(path, config)
        if rule.rule_id in file_of_rule:
            raise RuleValidationError(
                f"{path}: duplicate rule id {rule.rule_id!r} (already defined in {file_of_rule[rule.rule_id]})"
            )
        file_of_rule[rule.rule_id] = path.name
        rules.append(rule)

    version_input = "".join(f"{rule.source_file}\x1f{rule.source_sha256}\n" for rule in rules)
    version = "rs-" + sha256_hex(version_input.encode("utf-8"))[:12]
    return RuleSet(rules=tuple(sorted(rules, key=lambda rule: rule.rule_id)), version=version)


def _load_rule_file(path: Path, config: ThreatLensConfig) -> DetectionRule:
    try:
        if path.stat().st_size > _MAX_RULE_FILE_BYTES:
            raise RuleValidationError(f"{path}: rule file is larger than {_MAX_RULE_FILE_BYTES} bytes")
        raw = path.read_bytes()
    except OSError as exc:
        raise RuleValidationError(f"{path}: cannot read rule file: {exc.strerror}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuleValidationError(f"{path}: rule file is not valid UTF-8") from exc
    try:
        data = load_yaml_strict(text, str(path))
    except YamlLoadError as exc:
        raise RuleValidationError(str(exc)) from exc
    try:
        return _parse_rule(data, path.name, text, sha256_hex(raw), config)
    except _FieldError as exc:
        raise RuleValidationError(f"{path}: {exc}") from exc


# --------------------------------------------------------------------------- validation


def _parse_rule(data: object, source_file: str, text: str, source_sha256: str, config: ThreatLensConfig) -> DetectionRule:
    root = _mapping(data, "rule")
    _check_keys(root, "", _REQUIRED_RULE_KEYS, _OPTIONAL_RULE_KEYS)

    log_source = _enum(root["log_source"], "log_source", LogSource)
    tactic = _optional_matching(root["mitre_tactic"], "mitre_tactic", _TACTIC_PATTERN, "an ATT&CK tactic ID like TA0043")
    technique = _optional_matching(root["mitre_technique"], "mitre_technique", _TECHNIQUE_PATTERN,
                                   "an ATT&CK technique ID like T1595 or T1595.002")
    note = None if root["mitre_note"] is None else _text(root["mitre_note"], "mitre_note")
    if technique is not None and tactic is None:
        raise _FieldError("mitre_tactic is required when mitre_technique is set")
    if (tactic is None or technique is None) and note is None:
        raise _FieldError("mitre_note is required when mitre_tactic or mitre_technique is null (explain why)")

    stage = root["attack_stage"]
    stages = config.correlation.kill_chain_order
    if stage is not None and stage not in stages:
        raise _FieldError(f"attack_stage must be one of {list(stages)} or null, got {stage!r}")

    condition, matchers = _parse_detection(root["detection"], log_source, config.limits.max_rule_pattern_length)
    aggregation = None if root.get("aggregation") is None else _parse_aggregation(root["aggregation"])

    payload_evidence = root.get("payload_evidence", False)
    if not isinstance(payload_evidence, bool):
        raise _FieldError("payload_evidence must be true or false")
    if payload_evidence and log_source is not LogSource.NGINX:
        raise _FieldError("payload_evidence is only meaningful for nginx rules (auth events have no payload)")

    return DetectionRule(
        rule_id=_matching(root["id"], "id", _RULE_ID_PATTERN, "a rule ID like TL-001"),
        title=_text(root["title"], "title", _MAX_TITLE_LENGTH),
        severity=_enum(root["severity"], "severity", Severity),
        risk_points=_bounded_int(root["risk_points"], "risk_points", _MIN_RISK_POINTS, _MAX_RISK_POINTS),
        log_source=log_source,
        mitre_tactic=tactic,
        mitre_technique=technique,
        mitre_note=note,
        attack_stage=stage,
        description=_text(root["description"], "description"),
        rationale=_text(root["rationale"], "rationale"),
        limitations=_text(root["limitations"], "limitations"),
        false_positives=_text_list(root["false_positives"], "false_positives"),
        condition=condition,
        matchers=matchers,
        aggregation=aggregation,
        source_file=source_file,
        source_text=text,
        source_sha256=source_sha256,
        payload_evidence=payload_evidence,
    )


def _parse_detection(value: object, log_source: LogSource, max_pattern_length: int) -> tuple[MatchCondition, tuple[Matcher, ...]]:
    section = _mapping(value, "detection")
    _check_keys(section, "detection", {"condition", "matchers"})
    condition = _enum(section["condition"], "detection.condition", MatchCondition)
    items = section["matchers"]
    if not isinstance(items, list) or not items:
        raise _FieldError("detection.matchers must be a non-empty list")
    matchers = tuple(
        _parse_matcher(item, f"detection.matchers[{index}]", log_source, max_pattern_length)
        for index, item in enumerate(items)
    )
    return condition, matchers


def _parse_matcher(value: object, path: str, log_source: LogSource, max_pattern_length: int) -> Matcher:
    entry = _mapping(value, path)
    _check_keys(entry, path, {"field", "operator", "values"}, {"case_sensitive"})

    field = entry["field"]
    if field not in _ALL_FIELDS:
        raise _FieldError(f"{path}.field must be one of {_ALL_FIELDS}, got {field!r}")
    if field not in FIELDS_BY_SOURCE[log_source]:
        raise _FieldError(f"{path}.field {field!r} is not available for log_source '{log_source.value}'")
    operator = _enum(entry["operator"], f"{path}.operator", MatchOperator)

    values = entry["values"]
    if not isinstance(values, list) or not values:
        raise _FieldError(f"{path}.values must be a non-empty list")
    for index, item in enumerate(values):
        if not isinstance(item, str) or not item:
            raise _FieldError(f"{path}.values[{index}] must be a non-empty string")
        if len(item) > max_pattern_length:
            raise _FieldError(f"{path}.values[{index}] is longer than {max_pattern_length} characters")

    case_sensitive = entry.get("case_sensitive", False)
    if not isinstance(case_sensitive, bool):
        raise _FieldError(f"{path}.case_sensitive must be true or false")

    patterns: tuple[re.Pattern[str], ...] = ()
    if operator is MatchOperator.REGEX:
        flags = 0 if case_sensitive else re.IGNORECASE
        compiled = []
        for index, pattern in enumerate(values):
            try:
                check_regex_safety(pattern)
            except ValueError as exc:
                raise _FieldError(f"{path}.values[{index}]: {exc}") from exc
            compiled.append(re.compile(pattern, flags))
        patterns = tuple(compiled)

    return Matcher(field=field, operator=operator, values=tuple(values),
                   case_sensitive=case_sensitive, patterns=patterns)


def _parse_aggregation(value: object) -> Aggregation:
    section = _mapping(value, "aggregation")
    _check_keys(section, "aggregation", {"group_by", "count", "timeframe_seconds"})
    group_by = section["group_by"]
    if group_by not in _GROUP_BY_FIELDS:
        raise _FieldError(f"aggregation.group_by must be one of {list(_GROUP_BY_FIELDS)} (findings belong to one actor)")
    return Aggregation(
        group_by=group_by,
        count=_bounded_int(section["count"], "aggregation.count", _MIN_AGGREGATION_COUNT, None),
        timeframe_seconds=_bounded_int(section["timeframe_seconds"], "aggregation.timeframe_seconds", 1, None),
    )


# --------------------------------------------------------------------------- regex safety


def check_regex_safety(pattern: str) -> None:
    """Reject regexes that are invalid or prone to catastrophic backtracking.

    Python's ``re`` has no timeout, so risky shapes are refused before compiling:

    - a repeat that can run more than once and contains an unbounded repeat
      (``(a+)+``, ``(\\s+select)+``, ``(a|b+)*``): the classic exponential case;
    - backreferences and conditional groups (``(a)\\1``, ``(?(1)a|b)``).

    Raises ``ValueError`` with a readable reason.
    """
    try:
        parsed = _regex_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    _check_subpattern(parsed)


def _check_subpattern(subpattern: Any) -> None:
    for op, argument in subpattern:
        if op in _BACKREFERENCE_OPS:
            raise ValueError("backreferences and conditional groups are not allowed")
        if op in _REPEAT_OPS:
            _minimum, maximum, body = argument
            if maximum > 1 and _contains_unbounded_repeat(body):
                raise ValueError("nested quantifier: a repeated group contains an unbounded repeat")
        for child in _children(op, argument):
            _check_subpattern(child)


def _contains_unbounded_repeat(subpattern: Any) -> bool:
    for op, argument in subpattern:
        if op in _REPEAT_OPS and argument[1] == _regex_parser.MAXREPEAT:
            return True
        if any(_contains_unbounded_repeat(child) for child in _children(op, argument)):
            return True
    return False


def _children(op: Any, argument: Any) -> list[Any]:
    """Sub-patterns nested inside one parsed regex node."""
    if op in _REPEAT_OPS:
        return [argument[2]]
    if op is _regex_parser.SUBPATTERN:
        return [argument[3]]
    if op is _regex_parser.BRANCH:
        return list(argument[1])
    if op in (_regex_parser.ASSERT, _regex_parser.ASSERT_NOT):
        return [argument[1]]
    if op is _regex_parser.ATOMIC_GROUP:
        return [argument]
    return []


# --------------------------------------------------------------------------- small validators


def _mapping(value: object, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _FieldError(f"{path} must be a mapping")
    return value


def _check_keys(section: dict[str, Any], path: str, expected: set[str], optional: set[str] | None = None) -> None:
    prefix = f"{path}." if path else ""
    allowed = expected | (optional or set())
    unknown = sorted(str(key) for key in section if key not in allowed)
    if unknown:
        raise _FieldError(f"unknown rule key: {prefix}{unknown[0]}")
    missing = sorted(expected - section.keys())
    if missing:
        raise _FieldError(f"missing rule key: {prefix}{missing[0]}")


def _enum(value: object, path: str, enum_cls: type[_EnumT]) -> _EnumT:
    allowed = [member.value for member in enum_cls]
    if value not in allowed:
        raise _FieldError(f"{path} must be one of {allowed}, got {value!r}")
    return enum_cls(value)


def _bounded_int(value: object, path: str, minimum: int, maximum: int | None) -> int:
    valid = isinstance(value, int) and not isinstance(value, bool) and value >= minimum
    if valid and maximum is not None:
        valid = value <= maximum
    if not valid:
        bounds = f"between {minimum} and {maximum}" if maximum is not None else f"of at least {minimum}"
        raise _FieldError(f"{path} must be an integer {bounds}")
    return value


def _matching(value: object, path: str, pattern: re.Pattern[str], expected: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise _FieldError(f"{path} must be {expected}, got {value!r}")
    return value


def _optional_matching(value: object, path: str, pattern: re.Pattern[str], expected: str) -> str | None:
    return None if value is None else _matching(value, path, pattern, f"{expected} or null")


def _text(value: object, path: str, max_length: int | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _FieldError(f"{path} must be a non-empty string")
    if max_length is not None and len(value) > max_length:
        raise _FieldError(f"{path} must be at most {max_length} characters")
    return value


def _text_list(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise _FieldError(f"{path} must be a non-empty list of strings")
    return tuple(_text(item, f"{path}[{index}]") for index, item in enumerate(value))

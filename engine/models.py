"""Shared data model for the ThreatLens engine.

Every component exchanges data through the types defined here:

- Enums give a fixed vocabulary (severity, risk level, status, log source, event type).
- ``NormalizedEvent`` is one raw log line after parsing. All log formats map to it.
- ``ParseError`` records a line that was rejected; ``SkippedLine`` records a valid
  line that is out of scope (for example a CRON entry in auth.log).
- ``DetectionRule`` (with ``Matcher`` and ``Aggregation``) is one validated YAML rule;
  ``RuleSet`` is all loaded rules plus their version.
- ``Finding`` is one rule firing for one actor against one target in one deduplication
  window, with ``EvidenceItem``s that point back to the exact raw log lines.
- ``Actor`` is everything one source IP did: its events, findings, risk score and a
  chronological ``TimelineEntry`` list.
- ``CorrelationEdge`` is the best evidence linking two actors on one target, and
  ``Campaign`` is a group of actors linked by edges that reach the campaign threshold.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

# Separator for hash inputs. It cannot appear in scenario IDs or file names,
# so different field combinations can never produce the same byte string.
_FIELD_SEPARATOR = "\x1f"
_EVENT_ID_PREFIX = "evt-"
_EVENT_ID_HEX_LENGTH = 16


class Severity(StrEnum):
    """Severity of a detection rule."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskLevel(StrEnum):
    """Classification of an actor's risk score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConfidenceLevel(StrEnum):
    """Classification of a campaign's correlation confidence."""

    WEAK = "WEAK"
    POSSIBLE = "POSSIBLE"
    STRONG = "STRONG"
    HIGH = "HIGH"


class Status(StrEnum):
    """Status of a finding or an actor."""

    ALERT = "ALERT"
    OBSERVED = "OBSERVED"


class LogSource(StrEnum):
    """Supported log sources."""

    NGINX = "nginx"
    AUTH = "auth"


class EventType(StrEnum):
    """Kinds of normalized events the parsers can produce."""

    HTTP_REQUEST = "http_request"
    AUTH_FAILURE = "auth_failure"
    AUTH_SUCCESS = "auth_success"
    AUTH_INVALID_USER = "auth_invalid_user"


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def make_event_id(scenario_id: str, source_file: str, line_number: int, raw_line: bytes) -> str:
    """Return a stable event ID for one raw log line.

    The ID depends on where the line came from (scenario, file, line number) and on
    its exact bytes, so re-running the engine on the same input gives the same IDs,
    and two identical lines on different line numbers still get different IDs.
    """
    prefix = _FIELD_SEPARATOR.join((scenario_id, source_file, str(line_number), ""))
    digest = sha256_hex(prefix.encode("utf-8") + raw_line)
    return _EVENT_ID_PREFIX + digest[:_EVENT_ID_HEX_LENGTH]


def ip_sort_key(ip: str) -> tuple[int, int]:
    """Sort key that orders IP addresses numerically, IPv4 before IPv6 (192.0.2.9 < 192.0.2.10)."""
    address = ipaddress.ip_address(ip)
    return address.version, int(address)


def format_utc(moment: datetime) -> str:
    """Format a UTC datetime as ``YYYY-MM-DDTHH:MM:SSZ`` (microseconds only when present).

    Raises ``ValueError`` for naive or non-UTC datetimes, so a timezone mistake cannot
    silently reach the output.
    """
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError(f"datetime {moment!r} is not in UTC")
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if moment.microsecond:
        text += f".{moment.microsecond:06d}"
    return text + "Z"


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    """One raw log line in the common ThreatLens event schema.

    Fields that do not apply to a log source are ``None`` (for example ``method``
    on an auth.log event). ``raw_log`` is the original line and is never modified.
    """

    event_id: str
    timestamp: datetime
    source_ip: str
    target: str
    log_source: LogSource
    event_type: EventType
    raw_log: str
    raw_sha256: str
    source_file: str
    line_number: int
    method: str | None = None
    path: str | None = None
    query: str | None = None
    decoded_target: str | None = None
    status_code: int | None = None
    user_agent: str | None = None
    username: str | None = None
    payload_signature: str | None = None
    duplicate_of: str | None = None

    def __post_init__(self) -> None:
        """Enforce the invariants every component relies on."""
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        if self.timestamp.utcoffset() != timedelta(0):
            raise ValueError("timestamp must be in UTC")
        try:
            ipaddress.ip_address(self.source_ip)
        except ValueError as exc:
            raise ValueError(f"source_ip is not a valid IP address: {self.source_ip!r}") from exc
        if self.line_number < 1:
            raise ValueError("line_number must be 1 or greater")


@dataclass(frozen=True, slots=True)
class ParseError:
    """A line that the strict parser rejected, kept so nothing disappears silently.

    ``reason`` is a stable code (for example ``invalid_ip``) suitable for grouping;
    ``detail`` is a human-readable explanation of what exactly was wrong.
    """

    source_file: str
    line_number: int
    reason: str
    raw_log: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class SkippedLine:
    """A valid line that ThreatLens does not analyse (for example a CRON entry)."""

    source_file: str
    line_number: int
    reason: str


class MatchOperator(StrEnum):
    """How a matcher compares an event field with its values."""

    EQUALS = "equals"
    CONTAINS = "contains"
    REGEX = "regex"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"


class MatchCondition(StrEnum):
    """Whether any or all matchers of a rule must match."""

    ANY = "any"
    ALL = "all"


@dataclass(frozen=True, slots=True)
class Matcher:
    """One condition of a rule: ``field`` compared with ``values`` using ``operator``.

    A matcher matches when the field matches at least one of its values.
    ``patterns`` holds the compiled regexes for ``REGEX`` matchers and is empty otherwise.
    """

    field: str
    operator: MatchOperator
    values: tuple[str, ...]
    case_sensitive: bool
    patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True, slots=True)
class Aggregation:
    """Threshold rule: at least ``count`` matching events per ``group_by`` value within ``timeframe_seconds``."""

    group_by: str
    count: int
    timeframe_seconds: int


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """A validated detection rule loaded from one YAML file.

    ``source_text`` is the rule file exactly as loaded and ``source_sha256`` its hash:
    together they are the rule snapshot attached to every finding the rule produces.
    ``payload_evidence`` marks rules whose matches are about the payload itself (TL-003);
    only their findings carry payload signatures into campaign correlation (decision D9).
    """

    rule_id: str
    title: str
    severity: Severity
    risk_points: int
    log_source: LogSource
    mitre_tactic: str | None
    mitre_technique: str | None
    mitre_note: str | None
    attack_stage: str | None
    description: str
    rationale: str
    limitations: str
    false_positives: tuple[str, ...]
    condition: MatchCondition
    matchers: tuple[Matcher, ...]
    aggregation: Aggregation | None
    source_file: str
    source_text: str
    source_sha256: str
    payload_evidence: bool = False


@dataclass(frozen=True, slots=True)
class RuleSet:
    """All loaded rules, sorted by ``rule_id``, and a version derived from the rule files."""

    rules: tuple[DetectionRule, ...]
    version: str


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    """One raw log line supporting a finding, copied unchanged from its event."""

    event_id: str
    timestamp: datetime
    source_file: str
    line_number: int
    raw_log: str
    raw_sha256: str
    duplicate_of: str | None


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule firing for one actor (source IP) against one target in one deduplication window.

    ``timestamp`` is the detection time: the first matching event, or for threshold
    rules the event that crossed the threshold. ``first_seen`` and ``last_seen`` span
    all evidence. ``matched_rule_yaml`` and ``rule_sha256`` snapshot the rule as it was
    when the finding was made.

    ``score_contribution``, ``status`` and ``alert_reason`` are ``None`` when the
    detector creates the finding; the risk engine fills them in.
    """

    finding_id: str
    rule_id: str
    title: str
    severity: Severity
    risk_points: int
    source_ip: str
    target: str
    log_source: LogSource
    mitre_tactic: str | None
    mitre_technique: str | None
    mitre_note: str | None
    attack_stage: str | None
    timestamp: datetime
    first_seen: datetime
    last_seen: datetime
    event_ids: tuple[str, ...]
    evidence: tuple[EvidenceItem, ...]
    payload_signatures: tuple[str, ...]
    matched_conditions: tuple[str, ...]
    detection_reason: str
    matched_rule_yaml: str
    rule_sha256: str
    score_contribution: int | None = None
    status: Status | None = None
    alert_reason: str | None = None


class TimelineEntryType(StrEnum):
    """Kind of item on a timeline."""

    EVENT = "event"
    FINDING = "finding"


@dataclass(frozen=True, slots=True)
class TimelineEntry:
    """One item on a chronological timeline: an event or a finding, with a short summary."""

    timestamp: datetime
    entry_type: TimelineEntryType
    ref_id: str
    source_ip: str
    target: str
    summary: str


@dataclass(frozen=True, slots=True)
class ScoreItem:
    """How much one rule added to an actor's risk score, and how many findings the cap left out."""

    rule_id: str
    risk_points: int
    counted_findings: int
    capped_findings: int
    subtotal: int


@dataclass(frozen=True, slots=True)
class Actor:
    """Everything one source IP did, with its risk score and status.

    ``status`` is ALERT if any of the actor's findings is an alert, otherwise OBSERVED.
    ``campaign_ids`` is filled in by the correlation engine.
    """

    source_ip: str
    risk_score: int
    risk_level: RiskLevel
    status: Status
    finding_ids: tuple[str, ...]
    event_ids: tuple[str, ...]
    campaign_ids: tuple[str, ...]
    timeline: tuple[TimelineEntry, ...]
    first_seen: datetime
    last_seen: datetime
    targets: tuple[str, ...]
    score_breakdown: tuple[ScoreItem, ...]


class CorrelationEvidenceType(StrEnum):
    """Kinds of evidence that link two actors."""

    SAME_TARGET = "same_target"
    TEMPORAL_PROXIMITY = "temporal_proximity"
    KILL_CHAIN_HANDOFF = "kill_chain_handoff"
    SHARED_PAYLOAD_SIGNATURE = "shared_payload_signature"


@dataclass(frozen=True, slots=True)
class CorrelationEvidence:
    """One piece of correlation evidence, the points it adds and a readable explanation."""

    evidence_type: CorrelationEvidenceType
    weight: int
    description: str


@dataclass(frozen=True, slots=True)
class CorrelationEdge:
    """The strongest evidence linking two actors on one target.

    ``ip_a`` sorts before ``ip_b`` numerically, and ``finding_id_a`` belongs to ``ip_a``.
    ``raw_score`` is the plain sum of the evidence weights; ``score`` is capped at 100.
    ``detected_at`` is when both findings of the pair had been detected.
    """

    ip_a: str
    ip_b: str
    target: str
    finding_id_a: str
    finding_id_b: str
    score: int
    raw_score: int
    confidence_level: ConfidenceLevel
    evidence: tuple[CorrelationEvidence, ...]
    detected_at: datetime


@dataclass(frozen=True, slots=True)
class Campaign:
    """Actors on one target linked by edges at or above the campaign threshold.

    ``confidence_score`` is the weakest edge needed to keep all members connected (the
    minimum of the maximum spanning tree). It measures the correlation evidence, not the
    probability that the actors are the same attacker. ``formed_at`` is when the last
    edge of that spanning tree became available.
    """

    campaign_id: str
    target: str
    actor_ips: tuple[str, ...]
    finding_ids: tuple[str, ...]
    confidence_score: int
    confidence_level: ConfidenceLevel
    confidence_reason: str
    edges: tuple[CorrelationEdge, ...]
    spanning_edges: tuple[CorrelationEdge, ...]
    first_seen: datetime
    last_seen: datetime
    formed_at: datetime

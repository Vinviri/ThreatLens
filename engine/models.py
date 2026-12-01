"""Shared data model for the ThreatLens engine.

Every component exchanges data through the types defined here:

- Enums give a fixed vocabulary (severity, risk level, status, log source, event type).
- ``NormalizedEvent`` is one raw log line after parsing. All log formats map to it.
- ``ParseError`` records a line that was rejected; ``SkippedLine`` records a valid
  line that is out of scope (for example a CRON entry in auth.log).

Finding, Actor and Campaign models are added in later sessions together with the
code that creates them.
"""

from __future__ import annotations

import hashlib
import ipaddress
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

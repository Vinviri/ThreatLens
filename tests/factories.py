"""Small builders for synthetic events and rules used by detector, risk and correlation tests.

All IPs come from documentation ranges. Each built event gets a unique line number
(and therefore a unique event ID) unless one is given explicitly.
"""

from __future__ import annotations

import itertools
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

from engine.models import (
    Aggregation,
    DetectionRule,
    EventType,
    EvidenceItem,
    Finding,
    LogSource,
    MatchCondition,
    Matcher,
    MatchOperator,
    NormalizedEvent,
    Severity,
    make_event_id,
    sha256_hex,
)

BASE_TIME = datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)
_line_numbers = itertools.count(1)


def at(seconds: float) -> datetime:
    """BASE_TIME plus ``seconds``."""
    return BASE_TIME + timedelta(seconds=seconds)


def http_event(
    seconds: float = 0, ip: str = "192.0.2.10", path: str = "/", query: str | None = None,
    user_agent: str | None = "Mozilla/5.0", status: int = 200, target: str = "web-server-01",
    method: str = "GET", line: int | None = None, duplicate_of: str | None = None,
) -> NormalizedEvent:
    """Build an Nginx event; ``query`` is the raw query string (percent-encoded)."""
    line = next(_line_numbers) if line is None else line
    raw = f"{ip} {method} {path}?{query} {status} {user_agent} t+{seconds} line{line}"
    decoded_query = None if query is None else unquote_plus(query)
    return NormalizedEvent(
        event_id=make_event_id("scenario_test", "access.log", line, raw.encode("utf-8")),
        timestamp=at(seconds),
        source_ip=ip,
        target=target,
        log_source=LogSource.NGINX,
        event_type=EventType.HTTP_REQUEST,
        raw_log=raw,
        raw_sha256=sha256_hex(raw.encode("utf-8")),
        source_file="access.log",
        line_number=line,
        method=method,
        path=path,
        query=query,
        decoded_target=path if decoded_query is None else f"{path}?{decoded_query}",
        status_code=status,
        user_agent=user_agent,
        payload_signature=sha256_hex(decoded_query.lower().encode("utf-8")) if decoded_query else None,
        duplicate_of=duplicate_of,
    )


def auth_event(
    seconds: float = 0, ip: str = "192.0.2.10", event_type: EventType = EventType.AUTH_FAILURE,
    username: str = "root", target: str = "web-server-01", line: int | None = None,
    duplicate_of: str | None = None,
) -> NormalizedEvent:
    """Build an auth.log event."""
    line = next(_line_numbers) if line is None else line
    raw = f"sshd {event_type} {username} from {ip} t+{seconds} line{line}"
    return NormalizedEvent(
        event_id=make_event_id("scenario_test", "auth.log", line, raw.encode("utf-8")),
        timestamp=at(seconds),
        source_ip=ip,
        target=target,
        log_source=LogSource.AUTH,
        event_type=event_type,
        raw_log=raw,
        raw_sha256=sha256_hex(raw.encode("utf-8")),
        source_file="auth.log",
        line_number=line,
        username=username,
        duplicate_of=duplicate_of,
    )


def matcher(field: str, operator: MatchOperator, values: list[str], case_sensitive: bool = False) -> Matcher:
    patterns: tuple[re.Pattern[str], ...] = ()
    if operator is MatchOperator.REGEX:
        flags = 0 if case_sensitive else re.IGNORECASE
        patterns = tuple(re.compile(value, flags) for value in values)
    return Matcher(field=field, operator=operator, values=tuple(values),
                   case_sensitive=case_sensitive, patterns=patterns)


def make_rule(
    matchers: list[Matcher], rule_id: str = "TL-901", condition: MatchCondition = MatchCondition.ANY,
    log_source: LogSource = LogSource.NGINX, aggregation: Aggregation | None = None,
    severity: Severity = Severity.LOW, risk_points: int = 5, attack_stage: str | None = "reconnaissance",
    payload_evidence: bool = False,
) -> DetectionRule:
    text = f"id: {rule_id}\n# synthetic rule for tests\n"
    return DetectionRule(
        rule_id=rule_id, title=f"Test rule {rule_id}", severity=severity, risk_points=risk_points,
        log_source=log_source, mitre_tactic="TA0043", mitre_technique="T1595", mitre_note=None,
        attack_stage=attack_stage, description="d", rationale="r", limitations="l", false_positives=("f",),
        condition=condition, matchers=tuple(matchers), aggregation=aggregation,
        source_file=f"{rule_id}.yaml", source_text=text, source_sha256=sha256_hex(text.encode("utf-8")),
        payload_evidence=payload_evidence,
    )


def make_finding(
    rule_id: str = "TL-901", ip: str = "192.0.2.10", seconds: float = 0, severity: Severity = Severity.LOW,
    risk_points: int = 5, target: str = "web-server-01", attack_stage: str | None = "reconnaissance",
    duration: float = 0, payload_signatures: tuple[str, ...] = (), events: list[NormalizedEvent] | None = None,
) -> Finding:
    """Build a finding directly (as the detector would), spanning ``[seconds, seconds + duration]``.

    Without ``events``, one synthetic evidence item is created so the finding is never empty.
    """
    if events is None:
        events = [http_event(seconds=seconds, ip=ip, target=target, path=f"/{rule_id.lower()}")]
    finding_id = "fnd-" + sha256_hex(f"{rule_id}|{ip}|{target}|{seconds}".encode("utf-8"))[:16]
    return Finding(
        finding_id=finding_id, rule_id=rule_id, title=f"Test rule {rule_id}", severity=severity,
        risk_points=risk_points, source_ip=ip, target=target, log_source=LogSource.NGINX,
        mitre_tactic=None, mitre_technique=None, mitre_note="test", attack_stage=attack_stage,
        timestamp=at(seconds), first_seen=at(seconds), last_seen=at(seconds + duration),
        event_ids=tuple(e.event_id for e in events),
        evidence=tuple(
            EvidenceItem(e.event_id, e.timestamp, e.source_file, e.line_number, e.raw_log, e.raw_sha256, e.duplicate_of)
            for e in events
        ),
        payload_signatures=payload_signatures, matched_conditions=("test",), detection_reason="test",
        matched_rule_yaml=f"id: {rule_id}\n", rule_sha256=sha256_hex(f"id: {rule_id}\n".encode("utf-8")),
    )

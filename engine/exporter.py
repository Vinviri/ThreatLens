"""Export: turn the analysis results into analysis_output.json.

The exporter copies results into a JSON document and writes it to disk. It never
changes a detection result. Three properties matter:

- **Deterministic.** Keys are sorted, lists keep the engine's deterministic order,
  datetimes are written as ``YYYY-MM-DDTHH:MM:SSZ`` and the file always uses LF line
  endings, so the same input gives the same bytes except ``metadata.generated_at``.
- **Atomic.** The document is written to a temporary file in the target folder,
  flushed to disk, then moved into place with ``os.replace``. A reader never sees a
  half-written file, and a failed write leaves nothing behind.
- **Contained.** Output goes only to ``<output root>/<scenario_id>/analysis_output.json``.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any

from engine import __version__
from engine.config import ScenarioConfig, ThreatLensConfig
from engine.correlation_engine import CorrelationResult
from engine.detector import DetectionResult
from engine.models import Finding, RuleSet, Status, TimelineEntryType
from engine.parsers import ParseResult
from engine.risk_engine import RiskAssessment

PROJECT_NAME = "ThreatLens"
SCHEMA_VERSION = "1.0"
OUTPUT_FILE_NAME = "analysis_output.json"
OUTPUT_TIMEZONE = "UTC"

_SCENARIO_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_]{0,63}")
_TIMELINE_ORDER = {TimelineEntryType.EVENT: 0, TimelineEntryType.FINDING: 1}


class ExportError(ValueError):
    """Raised when the report cannot be built or written."""


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """The output of every pipeline stage for one scenario."""

    scenario: ScenarioConfig
    config: ThreatLensConfig
    ruleset: RuleSet
    parse_result: ParseResult
    detection: DetectionResult
    risk: RiskAssessment
    correlation: CorrelationResult


# --------------------------------------------------------------------------- document


def build_report(result: AnalysisResult, generated_at: datetime) -> dict[str, Any]:
    """Build the analysis_output.json document as plain Python data."""
    if generated_at.tzinfo is None or generated_at.utcoffset() != timedelta(0):
        raise ExportError("generated_at must be a timezone-aware UTC datetime")

    findings = result.risk.findings
    actors = result.correlation.actors
    parse = result.parse_result
    alerts = [finding for finding in findings if finding.status is Status.ALERT]
    timeline = sorted(
        (entry for actor in actors for entry in actor.timeline),
        key=lambda entry: (entry.timestamp, _TIMELINE_ORDER[entry.entry_type], entry.ref_id),
    )
    events = sorted(parse.events, key=lambda event: (event.timestamp, event.event_id))

    return {
        "metadata": _metadata(result, generated_at),
        "summary": {
            "total_events": len(parse.events),
            "matched_events": len(result.detection.matched_event_ids),
            "total_findings": len(findings),
            "total_alerts": len(alerts),
            "total_actors": len(actors),
            "total_campaigns": len(result.correlation.campaigns),
            "total_parse_errors": len(parse.parse_errors),
            "total_skipped_lines": len(parse.skipped_lines),
            "total_correlation_edges": len(result.correlation.edges),
        },
        "actors": _jsonable(actors),
        "campaigns": _jsonable(result.correlation.campaigns),
        "findings": _jsonable(findings),
        "alerts": [_alert(finding) for finding in alerts],
        "timeline": _jsonable(timeline),
        "parse_errors": _jsonable(parse.parse_errors),
        "skipped_lines": _jsonable(parse.skipped_lines),
        "events": _jsonable(events),
        "correlation_edges": _jsonable(result.correlation.edges),
    }


def _metadata(result: AnalysisResult, generated_at: datetime) -> dict[str, Any]:
    scenario = result.scenario
    return {
        "project": PROJECT_NAME,
        "schema_version": SCHEMA_VERSION,
        "engine_version": __version__,
        "ruleset_version": result.ruleset.version,
        "generated_at": _iso(generated_at),
        "scenario": {
            "scenario_id": scenario.scenario_id,
            "title": scenario.title,
            "description": scenario.description,
        },
        "timestamp_timezone": OUTPUT_TIMEZONE,
        "configuration": _configuration(result.config),
        "rules": [
            {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "severity": rule.severity.value,
                "risk_points": rule.risk_points,
                "source_file": rule.source_file,
                "source_sha256": rule.source_sha256,
            }
            for rule in result.ruleset.rules
        ],
    }


def _configuration(config: ThreatLensConfig) -> dict[str, Any]:
    """The thresholds the analysis used, as plain mappings (so the dashboard can show them)."""
    return {
        "dedup": _jsonable(config.dedup),
        "risk": {
            "levels": {level.value: minimum for level, minimum in config.risk.levels},
            "alert_escalation_score": config.risk.alert_escalation_score,
            "alert_severities": sorted(severity.value for severity in config.risk.alert_severities),
        },
        "correlation": {
            "window_seconds": config.correlation.window_seconds,
            "campaign_threshold": config.correlation.campaign_threshold,
            "weights": _jsonable(config.correlation.weights),
            "confidence_levels": {level.value: minimum for level, minimum in config.correlation.confidence_levels},
            "kill_chain_order": list(config.correlation.kill_chain_order),
        },
    }


def _alert(finding: Finding) -> dict[str, Any]:
    return {
        "finding_id": finding.finding_id,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "source_ip": finding.source_ip,
        "target": finding.target,
        "timestamp": _iso(finding.timestamp),
        "alert_reason": finding.alert_reason,
    }


def _jsonable(value: Any) -> Any:
    """Convert engine dataclasses, enums, datetimes and tuples into JSON-ready data."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: _jsonable(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return _iso(value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ExportError(f"cannot serialize value of type {type(value).__name__}")


def _iso(moment: datetime) -> str:
    """UTC datetime as ``YYYY-MM-DDTHH:MM:SSZ`` (with microseconds only if present)."""
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ExportError(f"datetime {moment!r} is not in UTC")
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if moment.microsecond:
        text += f".{moment.microsecond:06d}"
    return text + "Z"


# --------------------------------------------------------------------------- writing


def render_report(document: dict[str, Any]) -> str:
    """Serialize the document deterministically: sorted keys, 2-space indent, trailing newline."""
    return json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def output_path_for(output_root: Path, scenario_id: str) -> Path:
    """Return ``<output_root>/<scenario_id>/analysis_output.json``, refusing unsafe scenario IDs."""
    if not _SCENARIO_ID_PATTERN.fullmatch(scenario_id):
        raise ExportError(f"invalid scenario_id for an output folder: {scenario_id!r}")
    path = output_root / scenario_id / OUTPUT_FILE_NAME
    if not path.resolve().is_relative_to(output_root.resolve()):
        raise ExportError(f"output path {path} is outside {output_root}")
    return path


def write_report(text: str, path: Path) -> None:
    """Write ``text`` to ``path`` atomically (temporary file, fsync, os.replace), with LF line endings."""
    temporary: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError as exc:
        raise ExportError(f"cannot write {path}: {exc.strerror or exc}") from exc
    finally:
        if temporary is not None and os.path.exists(temporary):
            os.unlink(temporary)


def export_analysis(result: AnalysisResult, output_root: Path, generated_at: datetime) -> Path:
    """Build, render and atomically write the report; return the path written."""
    path = output_path_for(output_root, result.scenario.scenario_id)
    write_report(render_report(build_report(result, generated_at)), path)
    return path

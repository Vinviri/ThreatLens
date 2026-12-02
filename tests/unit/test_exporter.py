"""Unit tests for engine.exporter: JSON document, determinism and atomic writing."""

import json
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from factories import auth_event, http_event

import engine
from engine.config import ScenarioConfig, SourceSpec, load_config
from engine.correlation_engine import correlate
from engine.detector import detect
from engine.exporter import (
    OUTPUT_FILE_NAME,
    SCHEMA_VERSION,
    AnalysisResult,
    ExportError,
    build_report,
    export_analysis,
    output_path_for,
    render_report,
    write_report,
)
from engine.models import LogSource, ParseError, SkippedLine, Status
from engine.parsers import ParseResult
from engine.risk_engine import assess_risk
from engine.rule_loader import DEFAULT_RULES_DIR, load_rules

CONFIG = load_config()
GENERATED_AT = datetime(2026, 12, 2, 3, 4, 5, tzinfo=UTC)
A, B, C = "192.0.2.10", "198.51.100.7", "203.0.113.5"


def _result() -> AnalysisResult:
    events = [
        http_event(seconds=0, ip=A, path="/admin", user_agent="Nikto/2.5"),
        http_event(seconds=30, ip=B, path="/search", query="q=1%27%20UNION%20SELECT%201"),
        *[auth_event(seconds=60 + i * 10, ip=C) for i in range(5)],
        http_event(seconds=120, ip="198.51.100.20", path="/index.html"),
    ]
    parse = ParseResult(
        events=tuple(events),
        parse_errors=(ParseError("access.log", 9, "invalid_ip", "999.1.1.1 - - ...", "not a valid IP"),),
        skipped_lines=(SkippedLine("auth.log", 3, "unsupported_message"),),
    )
    ruleset = load_rules(DEFAULT_RULES_DIR, CONFIG)
    detection = detect(events, ruleset, CONFIG.dedup)
    risk = assess_risk(events, detection.findings, CONFIG.risk, CONFIG.dedup)
    correlation = correlate(risk.findings, risk.actors, CONFIG.correlation)
    scenario = ScenarioConfig(
        scenario_id="scenario_test", title="Test scenario", description="For exporter tests.", year=2026,
        timezone="Asia/Jakarta", sources=(SourceSpec("access.log", LogSource.NGINX, "web-server-01"),),
        directory=Path("unused"),
    )
    return AnalysisResult(scenario, CONFIG, ruleset, parse, detection, risk, correlation)


RESULT = _result()


def test_report_has_required_and_documented_keys():
    document = build_report(RESULT, GENERATED_AT)
    assert set(document) == {
        "metadata", "summary", "actors", "campaigns", "findings", "alerts", "timeline", "parse_errors",
        "skipped_lines", "events", "correlation_edges",
    }


def test_metadata():
    metadata = build_report(RESULT, GENERATED_AT)["metadata"]
    assert metadata["project"] == "ThreatLens"
    assert metadata["schema_version"] == SCHEMA_VERSION
    assert metadata["engine_version"] == engine.__version__
    assert metadata["ruleset_version"] == RESULT.ruleset.version
    assert metadata["generated_at"] == "2026-12-02T03:04:05Z"
    assert metadata["timestamp_timezone"] == "UTC"
    assert metadata["scenario"] == {"scenario_id": "scenario_test", "title": "Test scenario",
                                    "description": "For exporter tests."}
    configuration = metadata["configuration"]
    assert configuration["dedup"] == {"window_seconds": 300, "max_windows_per_rule": 3}
    assert configuration["risk"]["levels"] == {"LOW": 0, "MEDIUM": 20, "HIGH": 40, "CRITICAL": 60}
    assert configuration["risk"]["alert_severities"] == ["CRITICAL", "HIGH"]
    assert configuration["correlation"]["weights"] == {
        "same_target": 20, "temporal_proximity": 15, "kill_chain_handoff": 35, "shared_payload_signature": 40,
    }
    assert configuration["correlation"]["kill_chain_order"] == ["reconnaissance", "initial_access", "exploitation"]
    assert [rule["rule_id"] for rule in metadata["rules"]] == ["TL-001", "TL-002", "TL-003", "TL-004"]
    assert set(metadata["rules"][0]) == {"rule_id", "title", "severity", "risk_points", "source_file", "source_sha256"}


def test_summary_counts():
    document = build_report(RESULT, GENERATED_AT)
    assert document["summary"] == {
        "total_events": len(RESULT.parse_result.events),
        "matched_events": len(RESULT.detection.matched_event_ids),
        "total_findings": len(RESULT.risk.findings),
        "total_alerts": sum(1 for f in RESULT.risk.findings if f.status is Status.ALERT),
        "total_actors": len(RESULT.correlation.actors),
        "total_campaigns": len(RESULT.correlation.campaigns),
        "total_parse_errors": 1,
        "total_skipped_lines": 1,
        "total_correlation_edges": len(RESULT.correlation.edges),
    }
    assert document["summary"]["total_alerts"] >= 2  # TL-002 and TL-003 are HIGH


def test_alerts_reference_alert_findings():
    document = build_report(RESULT, GENERATED_AT)
    expected = [f.finding_id for f in RESULT.risk.findings if f.status is Status.ALERT]
    assert [alert["finding_id"] for alert in document["alerts"]] == expected
    assert set(document["alerts"][0]) == {
        "finding_id", "rule_id", "title", "severity", "source_ip", "target", "timestamp", "alert_reason",
    }


def test_values_are_serialized_plainly():
    document = build_report(RESULT, GENERATED_AT)
    finding = document["findings"][0]
    assert finding["timestamp"].endswith("Z")
    assert finding["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert finding["log_source"] in {"nginx", "auth"}
    assert isinstance(finding["event_ids"], list)
    assert set(finding["evidence"][0]) == {
        "event_id", "timestamp", "source_file", "line_number", "raw_log", "raw_sha256", "duplicate_of",
    }
    event = document["events"][0]
    assert event["event_type"] == "http_request" and event["timestamp"] == "2026-12-01T02:00:00Z"
    assert document["parse_errors"] == [{"source_file": "access.log", "line_number": 9, "reason": "invalid_ip",
                                         "raw_log": "999.1.1.1 - - ...", "detail": "not a valid IP"}]


def test_actors_include_campaign_ids_and_breakdown():
    actors = build_report(RESULT, GENERATED_AT)["actors"]
    assert [actor["source_ip"] for actor in actors] == [actor.source_ip for actor in RESULT.correlation.actors]
    assert {"campaign_ids", "score_breakdown", "timeline", "risk_level", "status"} <= set(actors[0])


def test_timeline_merges_all_actor_timelines_in_order():
    timeline = build_report(RESULT, GENERATED_AT)["timeline"]
    assert len(timeline) == sum(len(actor.timeline) for actor in RESULT.correlation.actors)
    order = {"event": 0, "finding": 1}
    keys = [(entry["timestamp"], order[entry["entry_type"]], entry["ref_id"]) for entry in timeline]
    assert keys == sorted(keys)


def test_generated_at_must_be_utc():
    with pytest.raises(ExportError, match="UTC"):
        build_report(RESULT, datetime(2026, 12, 2, 3, 4, 5))
    with pytest.raises(ExportError, match="UTC"):
        build_report(RESULT, datetime(2026, 12, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=7))))


def test_render_is_deterministic_and_only_generated_at_changes():
    first = render_report(build_report(RESULT, GENERATED_AT))
    again = render_report(build_report(RESULT, GENERATED_AT))
    later = render_report(build_report(RESULT, GENERATED_AT + timedelta(hours=1)))
    assert first == again
    differing = [(a, b) for a, b in zip(first.splitlines(), later.splitlines(), strict=True) if a != b]
    assert differing == [('    "generated_at": "2026-12-02T03:04:05Z",', '    "generated_at": "2026-12-02T04:04:05Z",')]


def test_render_sorts_keys_and_ends_with_newline():
    text = render_report({"b": 1, "a": {"d": 2, "c": 3}})
    assert text == '{\n  "a": {\n    "c": 3,\n    "d": 2\n  },\n  "b": 1\n}\n'


def test_output_path_for(tmp_path):
    assert output_path_for(tmp_path, "scenario_test") == tmp_path / "scenario_test" / OUTPUT_FILE_NAME
    for bad in ("../evil", "a/b", "", "Scenario"):
        with pytest.raises(ExportError, match="scenario_id"):
            output_path_for(tmp_path, bad)


def test_write_report_replaces_existing_file_atomically(tmp_path):
    path = tmp_path / "out" / OUTPUT_FILE_NAME
    write_report('{"old": true}\n', path)
    write_report('{"new": true}\n', path)
    assert json.loads(path.read_text(encoding="utf-8")) == {"new": True}
    assert sorted(p.name for p in path.parent.iterdir()) == [OUTPUT_FILE_NAME]


def test_written_file_uses_lf(tmp_path):
    path = tmp_path / OUTPUT_FILE_NAME
    write_report(render_report(build_report(RESULT, GENERATED_AT)), path)
    content = path.read_bytes()
    assert b"\r" not in content
    assert content.endswith(b"}\n")


def test_failed_write_leaves_no_files(tmp_path, monkeypatch):
    path = tmp_path / OUTPUT_FILE_NAME

    def broken_replace(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(ExportError, match="No space left"):
        write_report("{}\n", path)
    assert list(tmp_path.iterdir()) == []


def test_export_analysis_round_trip(tmp_path):
    path = export_analysis(RESULT, tmp_path, GENERATED_AT)
    assert path == tmp_path / "scenario_test" / OUTPUT_FILE_NAME
    assert json.loads(path.read_text(encoding="utf-8")) == build_report(RESULT, GENERATED_AT)

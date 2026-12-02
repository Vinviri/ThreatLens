"""Unit tests for engine.detector.detect: windows, aggregation, findings and evidence."""

import random
import re

from factories import at, auth_event, http_event, make_rule, matcher

from engine.config import DedupConfig, load_config
from engine.detector import detect
from engine.models import (
    Aggregation,
    EventType,
    LogSource,
    RuleSet,
    sha256_hex,
)
from engine.models import (
    MatchOperator as Op,
)
from engine.rule_loader import DEFAULT_RULES_DIR, load_rules

DEDUP = DedupConfig(window_seconds=300, max_windows_per_rule=3)
RECON = make_rule([matcher("decoded_target", Op.STARTSWITH, ["/admin", "/.env"])], rule_id="TL-901")
AGENT = make_rule([matcher("user_agent", Op.CONTAINS, ["nikto"])], rule_id="TL-904", attack_stage=None)
BRUTE = make_rule(
    [matcher("event_type", Op.EQUALS, ["auth_failure"])], rule_id="TL-902", log_source=LogSource.AUTH,
    aggregation=Aggregation(group_by="source_ip", count=5, timeframe_seconds=300), attack_stage="initial_access",
)


def _detect(events, *rules):
    return detect(events, RuleSet(rules=tuple(rules), version="rs-test"), DEDUP)


def _failures(seconds_list, ip="192.0.2.10", target="web-server-01"):
    return [auth_event(seconds=s, ip=ip, target=target) for s in seconds_list]


# --------------------------------------------------------------------------- non-aggregated rules


def test_brief_example_twenty_recon_requests_give_one_finding():
    events = [http_event(seconds=i * 12, path="/admin") for i in range(20)]  # 0 .. 228 s
    result = _detect(events, RECON)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.event_ids == tuple(event.event_id for event in events)
    assert finding.timestamp == finding.first_seen == at(0)
    assert finding.last_seen == at(228)
    assert (finding.rule_id, finding.source_ip, finding.target, finding.log_source) == (
        "TL-901", "192.0.2.10", "web-server-01", LogSource.NGINX,
    )
    assert (finding.severity, finding.risk_points, finding.attack_stage) == (RECON.severity, 5, "reconnaissance")
    assert (finding.mitre_tactic, finding.mitre_technique) == ("TA0043", "T1595")
    assert finding.matched_conditions == ("decoded_target startswith '/admin'",)
    assert "20 events from 192.0.2.10" in finding.detection_reason
    assert finding.score_contribution is None and finding.status is None and finding.alert_reason is None


def test_evidence_is_complete_and_unmodified():
    events = [http_event(seconds=0, path="/admin"), http_event(seconds=5, path="/.env")]
    finding = _detect(events, RECON).findings[0]
    assert [(e.event_id, e.raw_log, e.raw_sha256, e.source_file, e.line_number, e.timestamp)
            for e in finding.evidence] == [
        (ev.event_id, ev.raw_log, ev.raw_sha256, ev.source_file, ev.line_number, ev.timestamp) for ev in events
    ]
    assert all(item.raw_sha256 == sha256_hex(item.raw_log.encode("utf-8")) for item in finding.evidence)
    assert finding.matched_rule_yaml == RECON.source_text
    assert finding.rule_sha256 == RECON.source_sha256
    assert finding.matched_conditions == ("decoded_target startswith '/.env'", "decoded_target startswith '/admin'")


def test_window_boundary_is_exclusive():
    within = _detect([http_event(seconds=0, path="/admin"), http_event(seconds=299, path="/admin")], RECON)
    apart = _detect([http_event(seconds=0, path="/admin"), http_event(seconds=300, path="/admin")], RECON)
    assert len(within.findings) == 1
    assert [f.timestamp for f in apart.findings] == [at(0), at(300)]


def test_design_worked_example_two_windows():
    events = [http_event(seconds=i * 12, path="/admin", user_agent="Nikto") for i in range(20)]
    events += [http_event(seconds=1800 + i * 10, path="/admin", user_agent="Nikto") for i in range(8)]
    result = _detect(events, RECON, AGENT)
    summary = sorted((f.rule_id, f.timestamp, len(f.event_ids)) for f in result.findings)
    assert summary == [
        ("TL-901", at(0), 20), ("TL-901", at(1800), 8),
        ("TL-904", at(0), 20), ("TL-904", at(1800), 8),
    ]


def test_separate_findings_per_ip():
    events = [http_event(seconds=0, path="/admin", ip="192.0.2.10"), http_event(seconds=1, path="/admin", ip="198.51.100.7")]
    assert sorted(f.source_ip for f in _detect(events, RECON).findings) == ["192.0.2.10", "198.51.100.7"]


def test_separate_findings_per_target():
    events = [http_event(seconds=0, path="/admin", target="web-server-01"),
              http_event(seconds=1, path="/admin", target="web-server-02")]
    assert sorted(f.target for f in _detect(events, RECON).findings) == ["web-server-01", "web-server-02"]


def test_event_matched_by_two_rules():
    event = http_event(path="/admin", user_agent="Nikto/2.5")
    result = _detect([event, http_event(seconds=3, path="/index.html")], RECON, AGENT)
    assert sorted(f.rule_id for f in result.findings) == ["TL-901", "TL-904"]
    assert result.matched_event_ids == (event.event_id,)


def test_benign_events_produce_no_findings():
    events = [http_event(seconds=i, path=p) for i, p in enumerate(["/", "/index.html", "/products?id=3"])]
    result = _detect(events, RECON, AGENT)
    assert result.findings == ()
    assert result.matched_event_ids == ()


def test_payload_signatures_collected_for_payload_evidence_rules():
    payload_rule = make_rule([matcher("decoded_target", Op.STARTSWITH, ["/admin"])], rule_id="TL-903",
                             payload_evidence=True)
    events = [http_event(seconds=0, path="/admin", query="q=1%27"), http_event(seconds=1, path="/admin", query="q=1%27"),
              http_event(seconds=2, path="/admin")]
    finding = _detect(events, payload_rule).findings[0]
    assert finding.payload_signatures == (sha256_hex(b"q=1'"),)


def test_payload_signatures_ignored_for_other_rules():
    # Decision D9: a recon rule must not turn incidental query strings into correlation evidence.
    events = [http_event(seconds=0, path="/admin", query="lang=en")]
    finding = _detect(events, RECON).findings[0]
    assert events[0].payload_signature is not None  # the event keeps it for investigation
    assert finding.payload_signatures == ()


def test_finding_id_format_and_stability():
    events = [http_event(seconds=0, path="/admin")]
    first = _detect(events, RECON).findings[0].finding_id
    assert re.fullmatch(r"fnd-[0-9a-f]{16}", first)
    assert _detect(events, RECON).findings[0].finding_id == first


def test_input_order_does_not_matter():
    events = [http_event(seconds=i * 7, path="/admin", user_agent="Nikto", ip=ip)
              for i in range(30) for ip in ("192.0.2.10", "198.51.100.7")]
    events += _failures(range(0, 100, 10))
    expected = _detect(events, RECON, AGENT, BRUTE)
    shuffled = events[:]
    random.Random(42).shuffle(shuffled)
    assert _detect(shuffled, RECON, AGENT, BRUTE) == expected


def test_findings_sorted_by_timestamp():
    events = [http_event(seconds=500, path="/admin", ip="198.51.100.7"), http_event(seconds=0, path="/admin")]
    assert [f.timestamp for f in _detect(events, RECON).findings] == [at(0), at(500)]


# --------------------------------------------------------------------------- aggregated rules


def test_five_failures_within_timeframe_trigger_at_fifth():
    events = _failures([0, 10, 20, 30, 40])
    result = _detect(events, BRUTE)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.timestamp == at(40)
    assert finding.first_seen == at(0)
    assert finding.event_ids == tuple(e.event_id for e in events)
    assert "threshold" in finding.detection_reason
    assert set(result.matched_event_ids) == {e.event_id for e in events}


def test_four_failures_do_not_trigger():
    assert _detect(_failures([0, 10, 20, 30]), BRUTE).findings == ()


def test_threshold_boundary_is_inclusive():
    assert len(_detect(_failures([0, 75, 150, 225, 300]), BRUTE).findings) == 1
    assert _detect(_failures([0, 75, 150, 225, 301]), BRUTE).findings == ()


def test_slow_attempts_are_not_detected():
    # Low and slow: one attempt every 240 s never puts 5 inside 300 s (documented blind spot).
    assert _detect(_failures(range(0, 2400, 240)), BRUTE).findings == ()


def test_events_after_threshold_join_within_dedup_window():
    events = _failures([0, 10, 20, 30, 40, 100, 339, 340])
    findings = _detect(events, BRUTE).findings
    assert len(findings) == 1
    assert findings[0].event_ids == tuple(e.event_id for e in events[:7])  # 339 - 40 < 300; 340 is not
    assert findings[0].last_seen == at(339)


def test_counter_restarts_after_window_closes():
    first_burst = _failures([0, 10, 20, 30, 40])
    leftover = _failures([350, 360, 370, 380])          # 4 events after the window: not enough
    assert len(_detect(first_burst + leftover, BRUTE).findings) == 1
    second_burst = _failures([350, 360, 370, 380, 390])
    findings = _detect(first_burst + second_burst, BRUTE).findings
    assert [f.timestamp for f in findings] == [at(40), at(390)]


def test_duplicates_do_not_count_toward_threshold():
    events = _failures([0, 10, 20, 30])
    duplicate = auth_event(seconds=30, duplicate_of=events[-1].event_id)
    assert _detect([*events, duplicate], BRUTE).findings == ()


def test_duplicates_inside_window_are_evidence():
    events = _failures([0, 10, 20, 30])
    duplicate = auth_event(seconds=30, duplicate_of=events[-1].event_id)
    fifth = auth_event(seconds=40)
    finding = _detect([*events, duplicate, fifth], BRUTE).findings[0]
    assert duplicate.event_id in finding.event_ids
    assert finding.timestamp == at(40)


def test_other_auth_event_types_are_not_counted():
    events = _failures([0, 10, 20, 30])
    events += [auth_event(seconds=35, event_type=EventType.AUTH_INVALID_USER),
               auth_event(seconds=36, event_type=EventType.AUTH_SUCCESS)]
    assert _detect(events, BRUTE).findings == ()


def test_aggregation_is_per_ip():
    events = _failures([0, 10, 20], ip="192.0.2.10") + _failures([5, 15, 25], ip="198.51.100.7")
    assert _detect(events, BRUTE).findings == ()


# --------------------------------------------------------------------------- shipped rules


def test_shipped_rules_on_mixed_events():
    ruleset = load_rules(DEFAULT_RULES_DIR, load_config())
    events = [
        http_event(seconds=0, path="/admin", user_agent="Mozilla/5.0 (Nikto/2.5.0)"),
        http_event(seconds=30, path="/search", query="q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
                   user_agent="sqlmap/1.8", ip="198.51.100.7"),
        http_event(seconds=60, path="/products/union-select-shoes"),
        *_failures([100, 110, 120, 130, 140], ip="203.0.113.5"),
    ]
    result = detect(events, ruleset, load_config().dedup)
    assert sorted((f.rule_id, f.source_ip) for f in result.findings) == [
        ("TL-001", "192.0.2.10"),
        ("TL-002", "203.0.113.5"),
        ("TL-003", "198.51.100.7"),
        ("TL-004", "192.0.2.10"),
        ("TL-004", "198.51.100.7"),
    ]

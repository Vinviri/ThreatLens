# ThreatLens Phase 1 · Session 5 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn normalized events and loaded rules into findings with traceable evidence: per-event matching, threshold aggregation (TL-002), and deduplication windows.

**Architecture:** `engine/detector.py` has two layers:

- `match_event` decides whether one event matches one rule, and returns which conditions matched (used to explain the finding).
- `detect` sorts events deterministically, groups the matches per (source IP, rule, target), cuts each group into deduplication windows (or threshold bursts for aggregated rules), and builds one `Finding` per window.

Risk fields (`score_contribution`, `status`, `alert_reason`) stay `None`; the risk engine fills them in Session 6.

**Tech Stack:** Python 3.11 standard library.

**Spec:** design §6.4 (granularity, windows, aggregation, times), §6.1 (duplicates), brief §8, §10.

## Global Constraints

- Events are processed in (`timestamp`, `event_id`) order regardless of input order.
- A non-aggregated event joins a window when `t − t_open < dedup.window_seconds` (exclusive).
- An aggregation counts events with `t_last − t ≤ timeframe_seconds` (inclusive, "within 300 s").
- Duplicates (`duplicate_of` set) are evidence but never counted toward a threshold.
- The detector never computes scores or statuses.

## Review Focus

1. Events arrive merged from several files, out of time order. Results must not depend on input order. → `test_input_order_does_not_matter`
2. Boundaries: two recon events exactly 300 s apart are two windows; five failures spanning exactly 300 s trigger TL-002, but spanning 301 s do not. → boundary tests
3. One event matched by two rules (a `nikto` request to `/admin`) appears in both findings but counts once in `matched_event_ids`. → `test_event_matched_by_two_rules`
4. A duplicated log line must not complete a brute force. → `test_duplicates_do_not_count_toward_threshold`
5. One IP hitting two targets in the same window gives two findings, because correlation needs one target per finding. → `test_separate_findings_per_target`

---

### Task 1: Finding model and matching

**Files:**
- Modify: `engine/models.py`
- Create: `engine/detector.py`
- Test: `tests/unit/test_detector_matching.py`

**Interfaces:**
- Produces (models):
  - `EvidenceItem(event_id, timestamp: datetime, source_file, line_number: int, raw_log, raw_sha256, duplicate_of: str | None)`
  - `Finding(finding_id, rule_id, title, severity, risk_points, source_ip, target, log_source, mitre_tactic, mitre_technique, mitre_note, attack_stage, timestamp, first_seen, last_seen, event_ids: tuple[str, ...], evidence: tuple[EvidenceItem, ...], payload_signatures: tuple[str, ...], matched_conditions: tuple[str, ...], detection_reason: str, matched_rule_yaml: str, rule_sha256: str, score_contribution: int | None = None, status: Status | None = None, alert_reason: str | None = None)`
- Produces (detector):
  - `def match_event(rule: DetectionRule, event: NormalizedEvent) -> tuple[str, ...]`: the matched condition strings, or `()` for no match.
- Matching:
  - The event's `log_source` must equal the rule's.
  - The field value is read with `getattr`. `None` never matches. Other values are compared as `str` (so `status_code` 404 becomes `"404"`, and enums give their value).
  - Case-insensitive comparison uses `casefold()` unless `case_sensitive`.
  - `regex` uses `pattern.search`.
  - A matcher matches on its first matching value. `any` needs at least one matcher, `all` needs every matcher.
  - Condition string format: `"<field> <operator> '<value>'"`.

- [ ] Tests first (each operator, case sensitivity, `None`, int and enum fields, `any`/`all`, log source mismatch), run → FAIL, implement, run → PASS.

### Task 2: Windows, aggregation and findings

**Files:**
- Modify: `engine/detector.py`
- Test: `tests/unit/test_detector.py`

**Interfaces:**
- Consumes: `DedupConfig`, `RuleSet`, Task 1.
- Produces:
  - `DetectionResult(findings: tuple[Finding, ...], matched_event_ids: tuple[str, ...])`: findings sorted by (`timestamp`, `finding_id`); IDs sorted.
  - `def detect(events: Sequence[NormalizedEvent], ruleset: RuleSet, dedup: DedupConfig) -> DetectionResult`
- Identity:
  - `finding_id` = `fnd-` + the first 16 hex characters of SHA-256 over `rule_id`, `source_ip`, `target` and the first evidence `event_id`.
  - The detection `timestamp` is the first event of a window, or the threshold-crossing event for aggregated rules.
- Aggregation algorithm (per source IP and target):
  - Keep a sliding list of qualifying events within `timeframe_seconds` of the newest one, and count its non-duplicate events.
  - When the count reaches `count`, open a finding. Its evidence is the sliding list, and its detection time is the newest event.
  - Later qualifying events with `t − t_detect < dedup.window_seconds` join that finding.
  - The first event outside the window closes the finding and starts a fresh sliding list.

- [ ] Tests first (the brief's 20-recon example, window boundaries, the design §6.4 worked example, separation per IP / target / rule, threshold boundary, slow attempts, post-threshold evidence, counter restart, duplicates, other auth event types, determinism, evidence integrity), run → FAIL, implement, run → PASS.

### Task 3: Wrap-up

- [ ] Update design §6.4 with the matching semantics and the per-target key. Full suite passes. Commit `feat(engine): detector with aggregation, deduplication windows and evidence`.

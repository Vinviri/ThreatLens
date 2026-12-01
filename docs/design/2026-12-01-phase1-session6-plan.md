# ThreatLens Phase 1 · Session 6 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Score every actor with deduplicated, capped accumulation, classify the score, decide which findings are alerts, and build one actor record per source IP, with a chronological timeline.

**Architecture:** `engine/risk_engine.py` takes the parsed events and the detector's findings and returns:

- the findings with `score_contribution`, `status` and `alert_reason` filled in;
- one `Actor` per source IP seen in the events, including IPs with no findings (OBSERVED, score 0).

`campaign_ids` stay empty until the correlation engine (Session 7).

**Tech Stack:** Python 3.11 standard library.

**Spec:** design §6.4 (risk score, levels, finding and actor status, worked example), brief §4A, §9, §10.

## Global Constraints

- A finding contributes `risk_points` only if it is among the first `dedup.max_windows_per_rule` findings of its (source IP, rule) pair in (`timestamp`, `finding_id`) order; otherwise it contributes 0. Different rules always add separately.
- Levels come from `risk.levels`; alert rules come from `risk.alert_severities` and `risk.alert_escalation_score`. Nothing is hardcoded.
- The risk score is a prioritisation number, never a probability.
- Results must not depend on input order.

## Review Focus

1. A scanner active for an hour must not reach CRITICAL from one rule: the cap must hold, and the capped findings must stay visible as evidence. → `test_cap_limits_windows_per_rule`
2. A HIGH-severity finding must be an ALERT even when the actor's total score is low. → `test_high_severity_is_alert_regardless_of_score`
3. The escalation threshold is inclusive: an actor at exactly 60 escalates all findings, at 59 not. → `test_escalation_boundary`
4. IPs must sort numerically (`192.0.2.9` before `192.0.2.10`), or the actor list looks random to an analyst. → `test_actor_ordering`
5. In the timeline, a finding must come after the event that triggered it at the same second, so replay never shows a finding before its evidence. → `test_timeline_orders_event_before_finding`

---

### Task 1: Actor model and risk engine

**Files:**
- Modify: `engine/models.py`, `tests/unit/factories.py` (add `make_finding`)
- Create: `engine/risk_engine.py`
- Test: `tests/unit/test_risk_engine.py`

**Interfaces:**
- Produces (models):
  - `class TimelineEntryType(StrEnum)`: `EVENT="event"`, `FINDING="finding"`
  - `TimelineEntry(timestamp: datetime, entry_type: TimelineEntryType, ref_id: str, source_ip: str, target: str, summary: str)`
  - `ScoreItem(rule_id: str, risk_points: int, counted_findings: int, capped_findings: int, subtotal: int)`
  - `Actor(source_ip, risk_score: int, risk_level: RiskLevel, status: Status, finding_ids: tuple[str, ...], event_ids: tuple[str, ...], campaign_ids: tuple[str, ...], timeline: tuple[TimelineEntry, ...], first_seen: datetime, last_seen: datetime, targets: tuple[str, ...], score_breakdown: tuple[ScoreItem, ...])`
- Produces (risk_engine):
  - `def classify_risk(score: int, levels: tuple[tuple[RiskLevel, int], ...]) -> RiskLevel`
  - `RiskAssessment(findings: tuple[Finding, ...], actors: tuple[Actor, ...])`
  - `def assess_risk(events: Sequence[NormalizedEvent], findings: Sequence[Finding], risk: RiskConfig, dedup: DedupConfig) -> RiskAssessment`
- Rules:
  - `alert_reason` is `"severity"` when the rule's severity is in `alert_severities`, otherwise `"actor_risk"` when the actor score ≥ `alert_escalation_score`, otherwise `None` with status OBSERVED.
  - Actors are sorted by `risk_score` descending, then by IP numerically (IP version first).
  - The timeline holds the actor's events and findings, sorted by (`timestamp`, event before finding, `ref_id`).
  - Event summary: `"GET /path?query -> 404"` or `"auth_failure for user root"`. Finding summary: `"TL-001 <title> (LOW, OBSERVED)"`.
  - `score_breakdown` has one item per rule, sorted by `rule_id`.

- [ ] Tests first: level boundaries, the brief's example, the design §6.4 worked example, cap, severity alert, escalation boundary, actor without findings, actor fields, breakdown, ordering, timeline order, determinism. Run → FAIL, implement, run → PASS.

### Task 2: Wrap-up

- [ ] Update design §6.4 with the actor fields and the `alert_reason` precedence. Full suite passes. Commit `feat(engine): risk engine with capped scoring, alert escalation and actors`.

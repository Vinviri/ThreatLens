# ThreatLens Phase 1 · Session 7 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Link actors into campaigns using weighted correlation evidence between their findings, group them with connected components, and score each campaign by its weakest necessary link.

**Architecture:** `engine/correlation_engine.py` works per target:

1. For every pair of actors, score every pair of their findings: the gate (same target, evidence gap ≤ window), plus handoff and shared payload. Keep the best pair as the actor-pair edge, with its evidence list.
2. Keep edges at or above the campaign threshold, and find connected components.
3. For each component, build a maximum spanning tree. Its weakest edge is the campaign confidence; its latest pair detection time is `formed_at`.

All edges that passed the gate (including WEAK and POSSIBLE ones) are returned, so an analyst can see why actors were *not* grouped.

**Tech Stack:** Python 3.11 standard library.

**Spec:** design §6.5, brief §4B.

## Global Constraints

- Weights, window, threshold, confidence levels and kill-chain order come from `CorrelationConfig`.
- Only events attached to findings are used (the findings' `first_seen`, `last_seen` and `payload_signatures`), never other activity of the actor.
- Same target and time alone (35) can never reach the threshold.
- Pair scores are capped at 100; campaign confidence is the bottleneck of the maximum spanning tree, never a sum.
- Results must not depend on input order.

## Review Focus

1. Botnet noise: several unrelated scanners hitting the same host in the same 10 minutes must not form a campaign. → `test_target_and_time_alone_is_not_a_campaign`, `test_botnet_like_noise_has_no_campaign`
2. The time gate must use finding evidence intervals, and 600 s is inclusive. → `test_window_boundary`, `test_overlapping_intervals_have_zero_gap`
3. A handoff needs the earlier stage to start first. Exploitation followed by reconnaissance is not a handoff. → `test_handoff_requires_earlier_stage_first`
4. A User-Agent-only finding (`attack_stage: null`) must never create a handoff. → `test_null_stage_never_hands_off`
5. One actor active against two targets can be in two campaigns, and its record must list both. → `test_actor_in_two_campaigns`

---

### Task 1: Campaign model and correlation

**Files:**
- Modify: `engine/models.py`, `engine/config.py` (generic `classify_level`), `engine/risk_engine.py` (use it)
- Create: `engine/correlation_engine.py`
- Test: `tests/unit/test_correlation_engine.py`

**Interfaces:**
- Produces (config):
  - `def classify_level(score: int, levels: tuple[tuple[L, int], ...]) -> L`, where `L` is any level enum. `risk_engine.classify_risk` delegates to it.
- Produces (models):
  - `class CorrelationEvidenceType(StrEnum)`: `SAME_TARGET`, `TEMPORAL_PROXIMITY`, `KILL_CHAIN_HANDOFF`, `SHARED_PAYLOAD_SIGNATURE` (values are snake_case)
  - `CorrelationEvidence(evidence_type, weight: int, description: str)`
  - `CorrelationEdge(ip_a, ip_b, target, finding_id_a, finding_id_b, score: int, raw_score: int, confidence_level: ConfidenceLevel, evidence: tuple[CorrelationEvidence, ...], detected_at: datetime)`, where `ip_a` < `ip_b` numerically.
  - `Campaign(campaign_id, target, actor_ips: tuple[str, ...], finding_ids: tuple[str, ...], confidence_score: int, confidence_level: ConfidenceLevel, confidence_reason: str, edges: tuple[CorrelationEdge, ...], spanning_edges: tuple[CorrelationEdge, ...], first_seen, last_seen, formed_at)`
- Produces (correlation_engine):
  - `CorrelationResult(campaigns: tuple[Campaign, ...], edges: tuple[CorrelationEdge, ...], actors: tuple[Actor, ...])`. Campaigns are sorted by (`formed_at`, `campaign_id`); edges by (target, `ip_a`, `ip_b`); actors keep their input order, with `campaign_ids` filled in.
  - `def correlate(findings: Sequence[Finding], actors: Sequence[Actor], config: CorrelationConfig) -> CorrelationResult`
- Definitions:
  - Gap = `max(0, later first_seen − earlier last_seen)`.
  - Handoff exists if, for some orientation (x, y), `stage(x)` comes strictly before `stage(y)` in `kill_chain_order`, `x.first_seen ≤ y.first_seen`, and both stages are non-null.
  - Edge tie-break: the highest score, then the smallest (`finding_id_a`, `finding_id_b`).
  - Spanning tree (Kruskal): edges sorted by (−score, `ip_a`, `ip_b`).
  - Campaign `finding_ids` are the findings used by its strong edges, in chronological order.
  - `campaign_id` = `cmp-` + the first 12 hex characters of SHA-256 over `target` and the sorted member IPs.

- [ ] Tests first: the design's Scenario 3 example (70 STRONG), target + time only, window boundary, overlap, other target, handoff order, same stage, null stage, payload identical vs different, cap at 100, weakest link with an extra edge, two campaigns, actor in two campaigns, determinism, empty input, and an end-to-end run detector → risk → correlation. Run → FAIL, implement, run → PASS.

### Task 2: Wrap-up

- [ ] Update design §6.5 with the edge and campaign fields. Full suite passes. Commit `feat(engine): weighted evidence correlation and campaign grouping`.

# ThreatLens Phase 3 · Session P3-3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Overview and Actors views, both showing the investigation as of replay time T.

**Spec:** Phase 3 design §3 (tokens, restraint), §4 (layout), §5 (actor as of T); brief §14 (main dashboard, actor-centric view).

## Global constraints

- Every number follows the replay snapshot (approach A). Nothing is recomputed beyond summing exported contributions.
- Engine strings are rendered as React text only.
- Findings are not yet clickable. The investigation drawer and its wiring arrive in P3-4 through one shared row component.

## Review focus

1. A per-rule score breakdown as of T must equal the engine's `score_breakdown` at the end. → `breakdownAt` test
2. A deep link to an actor that has not appeared yet at T (`#/actors/192.0.2.99` while the replay is at 07:05) must explain itself and offer a jump, not show a blank panel. → ActorsPage test
3. Scenarios without campaigns must say why there is none, not leave an empty box. → Overview test for Scenario 1-like data
4. Hostile text in a timeline summary (`<img onerror>`) must render as text. → ActorsPage test
5. A score above 100 must not overflow the risk bar. → `RiskBar` caps the width; the text keeps the real score

### Task 1: Shared pieces

- `components/`:
  - `RiskBar` (score, level colour, marks at the exported level minimums above 0, capped at 100);
  - `StatusPill` (Alert or Observed);
  - `Panel` (titled section);
  - `AttackBadges` (distinct tactic/technique pairs, or the rule's `mitre_note` when unmapped).
- `features/actors/actorModel.ts`:
  - `breakdownAt(findings) -> ScoreItem[]` (sorted by rule);
  - `timelineAt(actor, t)`;
  - `attackOf(findings)`.
- `features/campaigns/CampaignGraph.tsx`: circular layout. Spanning edges solid, other strong edges dashed, score labels, node ring coloured by the actor's level as of T. P3-4 extends it with POSSIBLE edges.
- `ReplayProvider` gains an optional `initialTime` (tests, and later deep links).

### Task 2: Overview (`pages/OverviewPage.tsx`)

- Scenario description.
- Stat strip: events, findings, alerts, actors, campaigns as of T.
- Actors by risk: the actors with findings, with IP buttons opening the actor; one line counts the actors without findings.
- Campaign panel: confidence, mini graph and reason, or a sentence explaining why there is none yet / at all.
- Detections feed: newest first, with time, severity, title, IP and an Alert marker.

### Task 3: Actors (`pages/ActorsPage.tsx`)

- **List:** every actor visible at T, with IP, bar, score and status; the selected one has `aria-current`.
- **Detail:**
  - IP, score and level, status, campaign links, ATT&CK badges;
  - a breakdown table (rule, points, counted, capped, subtotal);
  - first and last activity so far, targets;
  - a chronological timeline, with findings marked by severity.
- An actor that is not visible yet shows when it appears and a "Jump to first activity" button.

### Task 4: Wire in and verify

- The App routes Overview and Actors to the real pages; Campaigns and Parse log stay placeholders until P3-4.
- Tests, type-check, build, browser check at desktop and mobile widths, commit.

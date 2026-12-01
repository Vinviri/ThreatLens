# ThreatLens Phase 3 · Session P3-2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The replay model behind approach A. The whole dashboard is a view of the investigation as of time T. This session adds a deterministic clock that moves T, and the time spine that shows and controls it.

**Spec:** Phase 3 design §5 (replay model), §3 (time spine), §4; brief §15.

## Global constraints

- No detection in the browser. The replay filters exported records and sums exported `score_contribution` values. Levels and escalation use the exported `metadata.configuration`.
- The clock is a pure reducer. `tick` adds `speed × 3000` ms of simulated time. No wall-clock time enters the state.
- Order at equal timestamps: event, finding, campaign, each by ID.

## Review focus

1. Browser aggregation must reproduce the engine. At the end of the replay, every actor's score, level and status must equal the exported values. → `actors at the end match the engine`
2. A finding visible one millisecond before its detection time would break §15.5. → boundary test at `timestamp − 1` and `timestamp`
3. Changing speed mid-replay must not reorder anything. → same reveal order at 1× and 5×
4. Switching tabs while playing must not reset T. → App test with fake timers
5. IPv6 actors must sort numerically like IPv4. → `compareIp` tests

### Task 1: Model (`src/features/replay/replayModel.ts`) and tests

- `toMs`, `compareIp`.
- `buildReplayIndex(analysis) -> ReplayIndex`: items sorted once, plus range, actor first-event times and risk thresholds.
- `ClockState {t, playing, speed}` and `clockReducer` with `play | pause | reset | tick | seek | speed`. `initialClock(range)` starts at the end, paused.
- `snapshotAt(index, t) -> ReplaySnapshot`: visible events, findings with `statusAtT`, campaigns, edges, actors with `scoreAtT`, `levelAtT` and `statusAtT`, and counts.
- `spineData(index, buckets)`: per-bucket event counts and finding and campaign markers.
- Tests: one per brief §15 requirement 1–10; risk as of T (203.0.113.70 at 07:00:00 → 15 LOW, at 07:02:00 → 45 HIGH ALERT); actor-risk escalation as of T; the end matching the engine; snapshot totals at the end equal to `summary`.

### Task 2: Context and time spine

- `ReplayProvider` (reducer, 100 ms interval while playing, memoised index and snapshot) and `useReplay()`.
- `TimeSpine`:
  - SVG density bars, finding dots by severity (clicking one seeks to its time), campaign diamond, playhead;
  - range-input scrubber (keyboard accessible, `aria-valuetext` = time);
  - controls: Play/Pause, Reset, speeds as `aria-pressed` buttons;
  - time readout, status sentence, legend.

### Task 3: Wire in and verify

- The App wraps the views in a `ReplayProvider` keyed by scenario. The spine replaces the time-range strip, and the Overview placeholder reads snapshot counts.
- App test: reset, play under fake timers, switch tab, T unchanged.
- Build, tests, browser check (desktop and mobile), commit.

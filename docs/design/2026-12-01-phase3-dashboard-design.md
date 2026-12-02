# ThreatLens Phase 3 — Dashboard Design

- **Date:** 2026-12-01
- **Status:** Approach A approved by the project owner on 2026-12-01. The visual direction and the technical calls below were presented with the mockup and not objected to.
- **Spec:** brief §14 (dashboard), §15 (live replay), §16 (HTML escaping), §19 Phase 3; engine output schema in design §6.7.

## 1. Intent

The dashboard turns `analysis_output.json` into an investigation that a recruiter or interviewer can explore online in a few minutes:

- what happened;
- who did it;
- why each alert exists;
- why some IPs were grouped into a campaign and others were not.

It reads JSON only. It never runs detection, scoring or correlation in the browser.

## 2. Approaches

| Approach | Summary | Decision |
|---|---|---|
| **A. Whole dashboard follows replay time** | Every view shows the investigation as of a time T. Replay moves T. Default T is the end of the scenario. | **Chosen.** Actors and campaigns visibly appear in their own views. Replay state survives tab changes. The brief's ordering rules follow from one filter. |
| B. Separate replay page | A replay tab with a live feed; other views always show the final state. | Rejected: replay feels bolted on, and a campaign cannot be watched forming in the campaign view. |

## 3. Visual direction

The brief pins: dark, clean, minimalist, professional SOC interface; neutral dark backgrounds; subtle borders; clear typography; consistent severity colours; readable charts; responsive.

- **Memorable element:** the **time spine**, a full-width strip under the header.
  - It shows event density per minute, findings as dots coloured by severity, and campaign formation as a violet diamond.
  - It is also the replay scrubber.
  - Everything else stays quiet.
- **Colour tokens:**

  | Token | Hex | Use |
  |---|---|---|
  | ground | `#171B21` | page |
  | panel | `#1E232B` | panels |
  | line | `#2C333D` | hairlines |
  | ink | `#E4E7EB` | primary text, playhead |
  | ink-2 | `#8E98A6` | secondary text |
  | code | `#12151A` | raw log and YAML blocks |
  | low | `#8FA3BF` | LOW |
  | medium | `#D9A63A` | MEDIUM |
  | high | `#E8813A` | HIGH |
  | critical | `#EE6A62` | CRITICAL (was `#E5534B`; lightened in P3-5 to reach 4.5:1 on raised surfaces) |
  | link | `#9D8CF0` | correlation and campaigns only |

- **Type:**
  - IBM Plex Sans for the interface, IBM Plex Mono only for machine data (IPs, hashes, raw logs, rule YAML).
  - Both are self-hosted via `@fontsource` packages, so the deployed page makes no request to an external server (brief §3.2).
  - Tabular numbers for times and scores.
- **Copy:** sentence case and plain words. No all-caps labels, no decorative eyebrows.
- **Restraint:** no gradients, glows or animated entrances. Motion only answers an action (drawer opening, replay advancing).

## 4. Layout

```
┌ header: ThreatLens · scenario selector · ruleset · "Synthetic data" ──────────┐
├ time spine (density bars, finding dots, campaign diamond, playhead) ─────────┤
│ ▶ ↺ 1× 2× 5×  07:08:20 UTC   "Campaign formed, 6 of 8 findings so far"      │
├ tabs: Overview | Actors | Campaigns | Parse log ──────────────────────────────┤
│ view                                                    │ drawer (right) ──┤
└─────────────────────────────────────────────────────────┴───────────────────┘
```

- **Overview:**
  - a stat strip (events, findings, alerts, actors, campaigns as of T);
  - actors by risk (risk bar with 20/40/60 marks);
  - campaign summary with a mini graph;
  - a detections feed, newest first.
- **Actors:**
  - a list (IP, score bar, level, status);
  - detail: score, level, status, campaign link, ATT&CK badges, a score breakdown table (rule, points, counted, capped, subtotal), and the actor timeline.
- **Campaigns:**
  - an SVG graph of member actors and every gated edge visible at T. Edges at or above the threshold are solid violet; the spanning-tree edges are emphasized; POSSIBLE edges are dashed grey, so the unrelated scanner is visibly not grouped.
  - Also: confidence and its reason sentence, an edge evidence table, and the forming findings in time order.
- **Parse log:** parse errors (reason, file, line, detail, raw text) and skipped-line counts per reason.
- **Investigation drawer:** opens for any finding.
  - Header: title, severity and alert reason, rule ID, ATT&CK tactic and technique (or the `mitre_note`), risk points, detection time.
  - Body: detection reason, matched conditions, evidence (raw log, file and line, SHA-256, duplicate marker), and the matched rule YAML (collapsed by default).
  - Action: Export incident report.
- **Responsive:**
  - two columns from 1024 px, one column below;
  - tabs scroll horizontally;
  - below 768 px the drawer becomes a full-width sheet;
  - the spine stays full width at every size.

## 5. Replay model (brief §15)

The replay never recomputes detection. It filters and sums values the engine exported.

- **Items:**
  - events (`timestamp`, `event_id`);
  - findings (`timestamp`, `finding_id`);
  - campaigns (`formed_at`, `campaign_id`);
  - correlation edges (`detected_at`).
- **Visible at T:** an event or finding with `timestamp ≤ T`, a campaign with `formed_at ≤ T`, an edge with `detected_at ≤ T`.
- **Order at equal times:** event, then finding, then campaign, each by ID, matching the engine's timeline (§15.4). A finding therefore never shows before its evidence (§15.5), and a campaign never shows before the findings that form it (§15.6).
- **Actor as of T:**
  - **Visible** once it has an event ≤ T.
  - **Score:** the sum of `score_contribution` of its findings visible at T.
  - **Level:** the score classified with the exported `metadata.configuration.risk.levels`.
  - **Finding status:** the exported status. The exception is `alert_reason: actor_risk`: that finding counts as ALERT only once the actor's score as of T reaches the exported `alert_escalation_score`.
- **Clock** (deterministic, §15.10):
  - State is `{t, playing, speed}`.
  - Each `tick` adds `speed × 3 s` of simulated time. Ticks are fired every 100 ms of real time, so 1× = 30 simulated seconds per real second.
  - The sequence of states depends only on the number of ticks, never on wall-clock timestamps, so changing speed changes the step size, never the order (§15.9).
- **Range:** from the first event to the last item (event, finding, campaign or edge).
- **Controls:**
  - On load, T = end (the full picture) and the clock is paused.
  - **Play** at the end restarts from the start.
  - **Pause** stops ticks (§15.7).
  - **Reset** sets T to just before the start and pauses (§15.8).
  - The spine is clickable and draggable to set T.
- **State lives in one React context above the tabs,** so changing tabs or opening the drawer never resets replay (§15 last line).

## 6. Data contract

- **Export:** `python scripts/export_dashboard_data.py` runs the engine for every scenario folder and writes `dashboard/public/data/<scenario_id>.json` (the exporter's document) plus `dashboard/public/data/index.json`, which lists `scenario_id`, `title`, `description`, `file` and `summary` for the selector.
- The files are written atomically with LF line endings and are git-ignored. Whether CI generates or commits them is a Phase 4 decision.
- **Loading:** the dashboard fetches relative URLs (`./data/...`), so it works under any GitHub Pages sub-path (`vite.config.ts` `base: "./"`).
- **Validation:** a hand-written runtime check verifies `schema_version === "1.0"` and the presence and type of every top-level key used, before any view renders.
- **Errors:** a failed load shows what went wrong and the command that fixes it.
- **Types:** TypeScript types mirror design §6.7 in one file.

## 7. Security (brief §16)

- Every engine string is rendered as React text: raw logs, decoded targets, summaries, conditions, reasons, YAML and descriptions. `dangerouslySetInnerHTML` is never used, and a test renders `<script>` and `<img onerror>` payloads and asserts they appear as text.
- The URL hash is parsed against known views. Unknown values fall back to Overview, and IDs are only used to look up records.
- **The Markdown report:**
  - raw logs and YAML go in code fences one backtick longer than the longest backtick run inside them;
  - inline values are escaped for Markdown;
  - the file is downloaded via a `Blob`, with nothing sent anywhere.
- No analytics, no external fonts or CDNs at runtime.

## 8. Incident report (`.md`)

The report covers the whole scenario, which is the incident:

- executive summary (counts, highest-risk actors, campaigns);
- incident metadata (scenario, ruleset, engine version, generated time, time range);
- affected actors (score, level, status, findings);
- timeline of findings;
- detection evidence per alert (reason, raw logs, hashes, rule ID);
- ATT&CK mapping (technique → findings, plus the TL-004 note);
- correlation findings (campaigns, confidence and reason, edges with evidence);
- recommended defensive actions.

The actions come from a static per-rule table in the dashboard, plus campaign-level actions; they are advice, not detection. The report is built by a pure function and unit-tested.

## 9. Testing

- **Vitest unit tests:**
  - data validation;
  - hash-route parsing;
  - replay reducer and selectors, one test per brief §15 requirement;
  - risk-as-of-T;
  - Markdown builder (fencing, escaping, sections).
- **React Testing Library:** the app loads a fixture scenario; tab switching keeps replay time; the drawer shows evidence; raw text is not interpreted as HTML.
- **Fixtures:** small JSON produced by the real engine from the committed scenarios, copied into the dashboard tests by the export script's test helper. No hand-faked analysis.
- **Manual check** in the built-in browser at desktop and mobile widths.

## 10. Stack and dependencies

- **Runtime:** React 19, Vite, TypeScript, Tailwind CSS 4 (`@tailwindcss/vite`), `lucide-react`, `@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono`.
- **Dev:** `vitest`, `jsdom`, `@testing-library/react`, `@testing-library/jest-dom`, `@testing-library/user-event`.
- Versions are pinned exactly in `package.json`, and `package-lock.json` is committed.
- **Not used:** chart or graph libraries (the spine and the campaign graph are hand-written SVG over small data), routers (hash state), state libraries (one context and a reducer).

Directory structure follows brief §5:

- `src/components/` — shared UI;
- `src/features/{actors,campaigns,replay,investigation}/`;
- `src/hooks/`, `src/pages/` (the four tab views), `src/utils/` (types, loading, formatting, report).

## 11. Sessions

| Session | Scope |
|---|---|
| P3-1 | Data export script; scaffold; types and validated loader; hash routing; app shell (header, scenario selector, tabs, loading and error states); design tokens |
| P3-2 | Replay model (reducer, selectors, risk as of T) with tests per §15; replay context; time spine and controls |
| P3-3 | Overview and Actors views |
| P3-4 | Campaigns view (graph, edges, evidence), investigation drawer, parse log |
| P3-5 | Incident report export; responsive and accessibility pass; Phase 3 review against brief §19 |

Each session ends with tests, a build, a browser check (screenshot) and a commit.

## 12. Left to the builder

- Exact spacing values within the token scale.
- Component boundaries inside each feature folder.
- Wording of empty states, following §3.

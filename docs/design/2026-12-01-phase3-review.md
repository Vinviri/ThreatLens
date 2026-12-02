# ThreatLens Phase 3 Review

**Scope:** the React dashboard (sessions P3-1 to P3-5), reviewed against brief §14, §15, §16 and the Phase 3 acceptance criteria in §19.

**State at review:**

- Dashboard: `vitest` 107 tests in 12 files pass; `npm run build` (`tsc --noEmit` and `vite build`) passes.
- Engine: `pytest` 392 passed, 1 skipped (the real symlink test, which needs Linux CI).
- Browser check in the built-in browser at 1280, 768 and 375 px.

## 1. Acceptance criteria (brief §19, Phase 3)

| Criterion | Evidence | Result |
|---|---|---|
| All scenarios can be selected | The header selector lists every entry of `data/index.json`; the choice lives in the URL hash (`?scenario=`). The App test switches scenario through the selector; the browser check opened all three. | ✅ |
| Replay works | One unit test per §15 requirement (section 3). The App test keeps the replay running while switching views. Browser: play, pause, reset, 1×/2×/5× and seeking. | ✅ |
| Actors and campaigns can be traced | Every IP, campaign ID and finding is a link: Overview → actor → finding → actor, campaign → member → finding. Opening an actor or campaign keeps an open finding. Links are shareable (`#/view/id?scenario=..&finding=fnd-..`), with tests for each path. | ✅ |
| Raw logs and matched YAML are shown safely | All engine text is rendered as React text, and there is no `dangerouslySetInnerHTML`, `innerHTML` or `eval` in `dashboard/src` (checked with grep). A drawer test renders `<script>` and `<b>` payloads and finds them as literal text. The Markdown report fences raw text and escapes everything else (section 4). | ✅ |
| The incident report can be downloaded | "Export incident report" in the drawer and "Export report" in the header. The download is a `Blob` and nothing is sent anywhere. Tests check the file name, type, content and that the URL is revoked. Browser: the Blob from the real button was read back (Scenario 3: 9.6 kB, LF only, all sections). | ✅ |
| The layout is responsive | No horizontal overflow at 1280, 768 or 375 px on any view, with the drawer open or closed. The drawer is 480 px from `sm` up and full width below; panels wrap; the risk bars scale. | ✅ |

## 2. Brief §14 traceability

| §14 item | Where |
|---|---|
| **Main dashboard:** total events, findings, alerts, actors, campaigns | Overview stat strip, as of replay time. At the end it equals the engine summary (`replayModel.test.ts`, App test 85/8/3/10/1). |
| Actor risk overview, campaign overview, recent detection activity | Overview: "Actors by risk", campaign panel, "Detections" feed (`OverviewPage.test.tsx`). |
| **Actor view:** IP, risk score, level, status, number of findings, ATT&CK badges, activity timeline, campaign association | `ActorsPage` and `actorModel` (`breakdownAt`, `timelineAt`, `attackOf`); `ActorsPage.test.tsx`. Every actor's score, level, status and breakdown match the engine at the end of the replay. |
| **Campaign view:** ID, related IPs, target, correlation score, confidence, evidence, chronological activity, relationship graph | `CampaignsPage` and `CorrelationGraph`. The edges that set the confidence are drawn solid, other strong links dashed, links below the threshold dotted. `CampaignsPage.test.tsx`. |
| **Investigation drawer:** finding ID, actor IP, severity, risk points, title, ATT&CK mapping, detection reason, event timestamp, raw log, matched YAML rule, SHA-256 | `InvestigationDrawer`; `InvestigationDrawer.test.tsx`. The finding ID was missing from the drawer itself (it was only in the URL) and was added in P3-5. |
| **Export Incident Report (.md)** with executive summary, metadata, affected actors, timeline, detection evidence, MITRE mapping, correlation findings, recommended actions | `incidentReport.ts`; `incidentReport.test.ts` checks the section order, Scenario 3 numbers, evidence and hashes for every alert, ATT&CK, campaign and actions. A **Limitations** section is added (section 6). |
| Visual direction: dark, neutral, subtle borders, consistent severity colours, readable charts | Design §3 tokens; severity colours come only from `severity.ts`; violet is reserved for correlation. |

## 3. Brief §15 replay

Each requirement has a numbered test in `features/replay/replayModel.test.ts`.

| # | Requirement | Test |
|---|---|---|
| 1 | Same JSON | "1. replays the same JSON: every visible record is an exported record" |
| 2 | No detection in the browser | "2. runs no detection: findings are exactly the exported findings" |
| 3 | Chronological | "3. reveals events chronologically" |
| 4 | Same timestamp ordered by `event_id` | "4. orders events with the same timestamp by event_id" |
| 5 | Finding only after its events | "5. shows a finding only once the events that triggered it are visible" |
| 6 | Campaign only after its evidence | "6. shows a campaign only when the findings that form it are visible" |
| 7 | Pause stops progression | "7. pause stops progression" |
| 8 | Reset restores the initial state | "8. reset returns to the initial replay state" |
| 9 | Speed never changes the order | "9. changing speed never changes the order" |
| 10 | Deterministic clock | "10. uses a deterministic simulated clock: N ticks move T by N × speed × 3 s" |
| — | Replay survives moving between views | App test "keeps the replay running while switching views" |

## 4. Brief §16 in the dashboard

- **Untrusted text.** Raw logs, decoded targets, reasons, conditions, notes and rule YAML are React text nodes. The hostile-payload tests cover the drawer and the report.
- **Markdown report.**
  - Raw logs go in code fences one backtick longer than the longest backtick run inside them. A test puts ```` ``` ```` and a heading inside a raw log and checks they stay in the fence.
  - Every other engine string is escaped: backslash, backtick, `*`, `_`, `[`, `]`, `<`, `>` and `|`. A test checks that no unescaped `<` remains outside fences.
  - Table cells also escape `|` inside inline code, because GFM splits cells on it.
- **Routing.** The hash is parsed against known views; a finding ID must match `fnd-` followed by 16 hex digits; IDs are only used for lookups (`useHashRoute.test.ts`).
- **Loading.** Only relative `./data/*.json` files are fetched, and their shape is validated before use (`loadAnalysis.test.ts`, 13 tests). Fonts are self-hosted, with no CDN, analytics or other runtime requests.

## 5. Accessibility and responsive pass (P3-5)

- **Text contrast** (WCAG target 4.5:1), measured for every text token on every surface:

  | Token | ground | panel | raised | code |
  |---|---|---|---|---|
  | ink | 13.93 | 12.72 | 11.49 | 14.75 |
  | ink-2 | 5.92 | 5.41 | 4.88 | 6.27 |
  | low | 6.71 | 6.13 | 5.54 | 7.11 |
  | medium | 7.79 | 7.11 | 6.42 | 8.25 |
  | high | 6.28 | 5.74 | 5.18 | 6.65 |
  | critical (before) `#E5534B` | 4.67 | **4.26** | **3.85** | 4.94 |
  | critical (now) `#EE6A62` | 5.66 | 5.17 | 4.66 | 5.99 |
  | link | 6.13 | 5.59 | 5.05 | 6.48 |

  `critical` failed on panel and raised and was lightened (section 6). The focus ring uses `link`, which is 5.59:1 on panel, above the 3:1 non-text minimum.

- **Keyboard:**
  - Visible `:focus-visible` outline everywhere.
  - The tabs follow the ARIA tab pattern (arrow keys, Home and End).
  - The drawer takes focus on open, closes with Escape, and now **returns focus to the control that opened it**. The App test fails without the fix, and the browser check confirmed it on the time spine.
- **Names:**
  - The drawer is a labelled `dialog`.
  - Spine dots carry the rule, severity, IP and time.
  - The graphs have text labels.
  - The browser tab title now names the scenario ("Coordinated attack · ThreatLens").
- **Not done:** a manual pass with a screen reader. Roles and names are checked by tests, but how they are announced is not.

## 6. Changes and decisions in P3-5

| Change | Reason |
|---|---|
| **`critical` token `#E5534B` → `#EE6A62`** | Text contrast 3.85:1 on raised surfaces, below 4.5:1. Recorded in Phase 3 design §3. |
| **The report adds a "Limitations" section** (brief §14 lists eight sections) | A report read outside the dashboard must say that the data is synthetic, the rules are pattern-based, the risk score is a ranking and campaign confidence is not a probability (design §7). |
| **Report scope is the whole scenario,** not the replay position | The scenario is the incident (Phase 3 design §8). The report says so, and the drawer footer repeats it. |
| **Export also in the header,** not only in the drawer | The brief puts the button in the drawer. Because the report covers the whole scenario, it is reachable without opening a finding. |
| **The executive summary names a successful login after a brute force** | In Scenario 3, 198.51.100.90 logged in as `webadmin` after its brute force, the most urgent fact. The actions section adds a matching credential action. |
| **Wording "so these actors were not grouped" → "these links do not group actors"** (report and Campaigns view) | Two actors can share a campaign through a third actor while their direct link is weak, so the old sentence could be false. The report now also lists the weak links, which shows why the scanner 192.0.2.99 stayed out. |

## 7. Bugs found in P3-5

- **Missing Finding ID.** The drawer did not show the finding ID that §14 lists. Added to the drawer header and to each alert in the report, with tests.
- **Misleading wording.** See section 6.
- **Wrong test assertion.** `not.toContain("<img")` failed on correctly escaped output (`\<img` contains `<img`). It was replaced by a check for unescaped `<` outside fences. This was a test bug, not a product bug.
- **Not a bug.** A console error `useEffect is not defined` came from one HMR reload between two edits of `App.tsx` (the call was added before its import). A full reload shows no errors.

## 8. Carried forward to Phase 4

- **Hardening:**
  - output size (each event appears three times in the JSON);
  - the font bundle includes Cyrillic and Vietnamese subsets the interface does not need;
  - `coverage` for the dashboard and the engine in CI.
- **CI/CD:**
  - GitHub Actions on Linux (where the real symlink test runs): `pytest`, `vitest`, `npm run build`;
  - GitHub Pages deployment (`base: "./"` is already set);
  - no push until requested.
- **Documentation:**
  - README with design §7 limitations and the scenario 2 blind spot;
  - `ARCHITECTURE.md`, `DETECTION_RULES.md`, `DATA_SCHEMA.md`;
  - `SAMPLE_INVESTIGATION.md` from the Scenario 3 report.
- **Known limits, documented rather than changed:**
  - The drawer is non-modal (`aria-modal="false"`, no focus trap), so the views stay usable beside it.
  - Safari does not focus buttons on click, so focus return there may fall back to the page.
  - Regex text in "Why it fired" is heavily escaped in the Markdown source but renders correctly.

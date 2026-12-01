# ThreatLens Phase 3 · Session P3-4 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:**

- A Campaigns view that shows why actors were grouped, and why others were not.
- An investigation drawer for any finding: evidence, hashes, the rule snapshot.
- A Parse log view.
- Findings become clickable everywhere.

**Spec:** Phase 3 design §4 (campaigns, drawer, parse log), §7 (security); brief §14 (campaign view, investigation drawer), §16 (HTML escaping).

## Global constraints

- Every engine string is React text: raw logs, YAML, reasons, conditions, evidence descriptions, parse-error text.
- The drawer is reachable by URL (`&finding=fnd-…`), so a finding can be shared and the back button closes it.
- The Campaigns view follows replay time like every other view. The Parse log describes the input files, so it does not.

## Review focus

1. The unrelated scanner (S) must be visibly not grouped. Its 35-point edges are drawn dashed grey and listed under the links below the threshold. → CampaignsPage test
2. Raw logs and rule YAML containing `<script>` or `<img onerror>` must stay text. → drawer and parse-log tests check that no element is created
3. Opening a finding that is detected later than the replay time must say so, not pretend it is current. → drawer test at 07:05 for C's TL-003
4. Escape and the close button both close the drawer and clear it from the URL. → App test
5. A capped finding shows "0 risk (window cap reached)", not a misleading +5. → drawer test on a synthetic capped finding

### Task 1: Route

- `Route` gains `finding: string | null`, parsed from `finding=` and accepted only if it matches `fnd-[0-9a-f]{16}`. `formatHashRoute` writes it.
- Tests are updated, plus cases for a valid and an invalid finding.

### Task 2: Campaigns (`pages/CampaignsPage.tsx`, `features/campaigns/CorrelationGraph.tsx`)

- **`CorrelationGraph`:** IPs on a circle; edges are spanning (solid violet, thicker), strong (dashed violet) or weak (dashed grey); score labels; node ring by level. `CampaignGraph` (Overview) becomes a thin wrapper.
- **Page:**
  - campaign selector when more than one;
  - confidence and reason;
  - graph of every edge visible at T on the campaign's target;
  - an edge evidence table (pair, score, evidence lines, linked findings as buttons) and the links below the threshold;
  - the forming findings in time order.
- **Without a campaign:** links so far, or the reason none formed.

### Task 3: Investigation drawer (`features/investigation/InvestigationDrawer.tsx`)

- **Badges:** severity and alert reason, rule, ATT&CK or note, risk contribution (the capped wording), detection time.
- **Body:**
  - the actor button;
  - a note when the finding is detected after T;
  - the detection reason and matched conditions;
  - the evidence list (raw log `<pre>`, file and line, SHA-256, duplicate marker);
  - the rule YAML in a `<details>` element.
- **Behaviour:** close button, Escape, focus moved into the drawer when it opens; a side panel on desktop and a full-width sheet on mobile.

### Task 4: Parse log (`pages/ParseLogPage.tsx`)

- A parse-error table (file and line, reason, detail, raw text) and skipped-line counts per file and reason, with explicit empty states.

### Task 5: Wire and verify

- Detection rows, actor-timeline findings, campaign findings, edge-linked findings and spine dots all open the drawer. A spine dot also seeks.
- App test: open from the feed, close with Escape; the hash is updated both times.
- Tests, type-check, build, browser check at desktop and mobile widths, commit.

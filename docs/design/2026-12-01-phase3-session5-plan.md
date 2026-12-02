# ThreatLens Phase 3 · Session P3-5 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:**

- A downloadable Markdown incident report with the brief's sections.
- An accessibility and responsive pass.
- The Phase 3 review against brief §19.

**Spec:** Phase 3 design §7 (Markdown safety), §8 (report), §9; brief §14 (report sections), §19 Phase 3 acceptance criteria.

## Global constraints

- The report covers the whole scenario, not the replay position, and says so.
- Untrusted text (raw logs, rule YAML) goes only into code fences longer than any backtick run inside it. Other engine text is Markdown-escaped, including `<` and `>`, so a viewer cannot render injected HTML.
- The report is built by a pure function. A fixed creation time gives the same bytes; the download uses a `Blob` and sends nothing anywhere.

## Review focus

1. A raw log containing three backticks must not close the fence early. → fence test
2. HTML in a detection reason must not survive into rendered Markdown. → escaping test
3. A brute force followed by a successful login must lead to a credential action naming the account. → Scenario 3 report test (`webadmin`)
4. A scenario without alerts or campaigns must still give a coherent report. → test on a no-alert variant
5. Closing the drawer must return keyboard focus to the control that opened it. → App test

### Task 1: Markdown helpers and report

- `utils/markdown.ts`:
  - `escapeText` (backslash, backtick, `*`, `_`, `[`, `]`, `<`, `>`, `|`; newlines become spaces);
  - `inlineCode` (backtick-safe);
  - `fence(text, info)`;
  - `table(headers, rows)`.
- `features/investigation/incidentReport.ts`: `buildIncidentReport(analysis, createdAt) -> string` and `reportFileName(analysis)`. Sections:
  1. Executive summary
  2. Incident metadata
  3. Affected actors
  4. Timeline of findings
  5. Detection evidence (every alert)
  6. ATT&CK mapping
  7. Correlation findings
  8. Recommended defensive actions (per-rule table, campaign, success after brute force)
  9. Limitations
- Tests for every Review focus item, the section order, and Scenario 3 numbers.

### Task 2: Download

- `utils/download.ts` `downloadText(fileName, text, type)`.
- "Export incident report" in the drawer footer and a compact "Export report" in the header.
- A test asserts a markdown `Blob`, the file name, and that the object URL is revoked.

### Task 3: Accessibility

- The drawer restores focus on close.
- `document.title` follows the scenario.
- Token contrast is checked and recorded (target 4.5:1 for text).

### Task 4: Browser check and review

- Check at 1280, 768 and 375 px; download a report and read it.
- `docs/design/2026-12-01-phase3-review.md` maps brief §14, §15, §16 and §19 to evidence.
- Commit, then stop for confirmation before Phase 4.

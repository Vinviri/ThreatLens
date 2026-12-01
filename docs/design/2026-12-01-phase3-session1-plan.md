# ThreatLens Phase 3 · Session P3-1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Engine output reaches the browser: an export script, the dashboard scaffold, typed and validated loading, hash routing, and the app shell with the scenario selector and tabs.

**Spec:** `docs/design/2026-12-01-phase3-dashboard-design.md` §3, §4, §6, §7, §10.

## Global constraints

- Exact dependency versions; `package-lock.json` committed.
- No runtime requests outside the page's own origin (fonts self-hosted).
- Engine strings are rendered as React text only.
- Relative data URLs (`./data/...`) and `base: "./"`.

## Review focus

1. Data missing because the export script was not run: the page must say what to run, not show a blank screen. → `loadAnalysis` error test plus the shell error state.
2. A JSON file from another schema version: rejected with a clear message. → `validateAnalysis` tests.
3. A hand-edited hash (`#/nonsense/<script>`): falls back to Overview, with no crash. → `parseHashRoute` tests.
4. The export script writes outside `dashboard/public/data`, or leaves a half-written file. → It reuses the exporter's contained, atomic writer; the test checks the folder contents.
5. Dark colours below readable contrast for secondary text. → Tokens checked: ink-2 `#8E98A6` on `#171B21` is about 6:1.

### Task 1: Export script

- Create `scripts/export_dashboard_data.py`: `export_all(scenarios_dir: Path, output_dir: Path, generated_at: datetime) -> list[dict]`, plus `main()` with `--scenarios` and `--output`.
- Writes `<id>.json` (`render_report(build_report(...))` via `write_report`) and `index.json`: `{"schema_version": "1.0", "generated_at", "scenarios": [{scenario_id, title, description, file, summary}]}` in scenario-ID order.
- Test `tests/integration/test_export_dashboard_data.py`: 3 scenarios; each file loads and has `schema_version` `1.0`; summary totals match; no stray files.
- `.gitignore`: `dashboard/public/data/`.

### Task 2: Scaffold

- `dashboard/` with Vite React-TS. Add Tailwind 4, `lucide-react`, the fontsource packages, Vitest, jsdom and Testing Library, all with exact versions.
- `vite.config.ts`: `base: "./"`, the Tailwind plugin, and the Vitest config (jsdom, setup file).
- Scripts: `dev`, `build` (`tsc -b && vite build`), `preview`, `test` (`vitest run`).
- `src/index.css`: Tailwind import and `@theme` tokens from design §3.

### Task 3: Types, loader, routing

- `src/utils/analysisTypes.ts`: types for the export document and the index.
- `src/utils/loadAnalysis.ts`:
  - `validateIndex(data: unknown): ScenarioIndex` and `validateAnalysis(data: unknown): AnalysisOutput` (throw `DataError` with a readable message);
  - `loadIndex()` and `loadAnalysis(file)`, which fetch, validate, and turn HTTP or JSON errors into `DataError`.
- `src/hooks/useHashRoute.ts`: `parseHashRoute(hash): Route` (views `overview | actors | campaigns | parse-log`, optional `id`, optional `scenario`), `formatHashRoute(route)`, and the `useHashRoute()` hook.
- Tests: valid and invalid documents; unknown and injected hashes; a round trip.

### Task 4: App shell

- `App.tsx`:
  - loads the index, selects the scenario from the hash or the first one, and loads its JSON;
  - header: name, scenario `<select>`, ruleset, "Synthetic data";
  - tab bar with `aria-selected`, keyboard-reachable;
  - placeholder panels per view, filled in P3-3 and P3-4;
  - loading and error states.
- Component test: renders the shell from a fixture, switches tabs through the hash, and shows the error message when the index fetch fails.

### Task 5: Verify and commit

- `npm run build` and `npm test` pass; Python `pytest` passes.
- `.claude/launch.json` dev server; browser check at desktop and mobile widths; screenshot.
- Commit: `feat(dashboard): scaffold, data export and app shell`.

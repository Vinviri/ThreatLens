# ThreatLens Phase 4 Review

**Scope:** hardening and portfolio release, sessions P4-1 to P4-3. Reviewed against brief §16, §17, §18 and the Phase 4 acceptance criteria in §19.

**State at review** (commit `f76b419` plus this document):

- Engine: `pytest` 392 passed, 1 skipped (the real symlink test, which runs on Linux CI); `ruff check .` clean.
- Dashboard: `vitest` 107 passed; `npm run build` (type-check and build) passes; `npm audit` reports 0 vulnerabilities.
- Every CI command reproduced in a fresh clone, from a new venv and `npm ci` to the build with exported data: all steps passed.

## 1. Acceptance criteria (brief §19, Phase 4)

| Criterion | Evidence | Result |
|---|---|---|
| The repository is tidy | 152 tracked files in the brief's §5 layout plus the recorded additions (D8). Generated output, `node_modules`, `dist` and the dashboard data are git-ignored and produced by scripts or CI. LF everywhere (`.gitattributes`, checked before each commit). Lint is clean, and there is one MIT licence. | ✅ |
| All tests pass | Engine: 393 tests (392 plus the symlink test on Linux). Dashboard: 107 tests. Both suites also pass in a fresh clone. | ✅ |
| The dashboard is deployed | `.github/workflows/ci.yml` builds the data with the engine and deploys `dashboard/dist` to GitHub Pages, and its commands passed locally from a fresh clone. **Not live yet:** creating the repository, pushing and enabling Pages wait for the owner's explicit request (owner instruction, Phase 1). | ⏳ waiting for approval |
| The README is complete | Every brief §17 item: overview, motivation, architecture diagram, tech stack, features, installation, usage, example output, screenshots, testing, limitations, roadmap. Plus a demo walkthrough, "what it demonstrates", deployment and dataset updates. | ✅ |
| The demo can be reproduced | Fresh-clone run: generate, analyse, export, `npm ci`, build. The scenario generator is byte-reproducible (tested). Engine output is deterministic apart from `generated_at` (tested). The README documents every command. | ✅ |
| Every limitation is explained | README "Limitations" (11 items). They cover design §7, the benchmark findings (scale, coincidental handoff at volume) and the demo's no-upload choice. Rules list their own limitations and false positives. | ✅ |

## 2. Brief §17 documentation

| Document | Brief items | File |
|---|---|---|
| README | all 12 | `README.md` |
| ARCHITECTURE | pipeline, components, event lifecycle, finding lifecycle, risk scoring, campaign correlation | `docs/ARCHITECTURE.md` |
| DETECTION_RULES | rule ID, logic, MITRE mapping, severity, risk points, false positives | `docs/DETECTION_RULES.md` |
| SAMPLE_INVESTIGATION | one investigation from raw log to incident report | `docs/SAMPLE_INVESTIGATION.md`, `docs/samples/scenario_3_incident_report.md` |
| DATA_SCHEMA | normalized event, finding, actor, campaign, JSON output | `docs/DATA_SCHEMA.md` |
| Added: performance | measured, not claimed | `docs/PERFORMANCE.md` |

Every relative link in these files resolves (checked with a script). The facts quoted in them were checked against the engine output: counts, IDs, hashes, summaries and test totals.

## 3. Brief §18 CI/CD and deployment

| §18 item | Where |
|---|---|
| Install Python and dependencies | `engine` job: Python 3.11 and 3.13, `pip install -e ".[dev]"` |
| Run pytest | `engine` job |
| Validate code | `ruff check .` (errors, imports, modern syntax, bugbear, bandit); `npm run typecheck`; a CLI smoke run; a check that the CSP is in the built page |
| Build the React dashboard | `dashboard` job: `npm ci`, vitest, build |
| Deploy with GitHub Pages | `deploy` job on push to `main` after both jobs pass: configure, upload and deploy Pages |
| The data path is static | `scripts/export_dashboard_data.py` writes `dashboard/public/data/`; Vite copies it into `dist/data/`; the dashboard fetches `./data/index.json` relative to its base `./` |
| Document how the dataset is generated and updated | README, "Deployment and updating the data" |
| Do not assume Pages runs Python | The engine runs in the `deploy` job; Pages receives only static files |

**Not yet verified on GitHub:**

- The workflow has not run on GitHub's runners. Its commands passed locally on Windows, but not on Ubuntu.
- Python 3.13 is not installed locally, so the 3.13 leg is unproven. The engine uses only the standard library and PyYAML; the one private API is `re._parser`, which is present in 3.11 to 3.13.
- The first push will show both. Any failure there is fixed before the demo link is announced.

## 4. Security review (brief §16)

| §16 item | Implementation | Test or check |
|---|---|---|
| YAML `safe_load` | One loader, a `SafeLoader` subclass that rejects duplicate keys (`engine/yaml_utils.py`) | `test_yaml_utils.py` (Python object tags, duplicate keys) |
| Regex validation | Structural check with CPython's parser: no nested unbounded repeats, no backreferences; length limit 512 | `test_rule_loader.py` (nested quantifiers, backreference, atomic group) |
| Input validation | Unknown keys, types and ranges are rejected in config, scenarios and rules; strict line formats | `test_config.py`, `test_scenario_config.py`, parser tests |
| IP validation | `ipaddress` with canonical form, in the parsers and model constructors | `test_models.py::test_rejects_invalid_ip`, parser tests |
| Timestamp validation | Fixed month table, offsets, UTC-only models, year rollover | `test_models.py` (naive or non-UTC rejected), parser tests |
| File size limits | 50 MiB per log, 8 KiB per line, size limits on config and rule files | `test_parse_loop.py::test_oversized_file_rejected`, `test_config.py::test_rejects_oversized_config`, `test_rule_loader.py::test_oversized_rule_file` |
| Atomic JSON output | Temporary file, `fsync`, `os.replace`, cleanup on failure | `test_exporter.py::test_write_report_replaces_existing_file_atomically` |
| SHA-256 evidence hashing | Raw line bytes, rule snapshots, ruleset version | parser, rule and exporter tests; shown in the drawer and the report |
| HTML escaping of raw logs | React text only. No `dangerouslySetInnerHTML`, `innerHTML` or `eval` in `dashboard/src` (grep). Markdown report: fences plus escaping. **New:** a production CSP. | `InvestigationDrawer.test.tsx` (hostile payloads), `incidentReport.test.ts` (fence break-out, HTML) |
| Path validation | Scenario files must stay inside the scenario folder and not be symlinks; the output stays inside the output root | `test_end_to_end_properties.py` (symlink refused: real on Linux, simulated everywhere) |
| Safe error handling | Expected problems give one `error:` line and exit 1; one bad log line never stops a run | CLI and parse-loop tests |
| No hardcoded secrets | There are none to protect. A pattern scan of the repository found nothing. | `grep` for key, secret, password and token assignments |
| Catastrophic backtracking | Regex structure check, line length limit, anchored parser patterns | above; adversarial timing in design §6.2 and §6.3 |
| Raw logs untrusted, never executed | Parsed by regex into fields; displayed as text; the CSP blocks inline and foreign scripts as a second layer | as above |

**Added in Phase 4:**

- **Content Security Policy** (`<meta>`, production build only): every source restricted to `'self'`, with `object-src`, `base-uri` and `form-action` set to `'none'`. The browser check found no violations, and fonts, data fetches, the report download and the drawer all work under it.
- **`ruff` with bandit rules.** The engine passes with no exceptions. Seeded `random` (synthetic data) and the tests' `subprocess` call of the CLI are ignored only in `scripts/` and `tests/`, with the reason recorded in `pyproject.toml`.
- **Dependencies.**
  - Runtime: PyYAML 6.0.4 and tzdata (Python); React, React DOM, Lucide and the fonts (dashboard).
  - `npm audit`: 0 vulnerabilities, both production-only and including dev dependencies.
  - Every dashboard version is pinned exactly, with a committed lockfile.
- **Privacy.** No analytics, CDNs or external fonts. A `no-referrer` policy. The public demo accepts no uploads.

## 5. Performance (details in `docs/PERFORMANCE.md`)

- **Engine:**
  - 100,000 lines in 18.9 s.
  - Parse, detect and risk scale linearly. Correlation grows faster but takes 3.5 s at 3,100 findings.
  - Export and output size dominate, at about 1.8 KB per line.
- **Dashboard:**
  - Production JavaScript is 85 KB gzipped.
  - A 10,000-line scenario (18 MB) loads in about 1.1 s.
  - One replay snapshot takes 0.88 ms against a 100 ms tick.
- **Decision: keep the output schema.** Timeline entries are already short references, so removing them saves about a quarter of the file but changes the brief's §11 structure. v1 documents the limit (about 10,000 lines per scenario for the dashboard) and lists compact output on the roadmap.
- **Finding.** The benchmark's random attackers all merge into one campaign. This is the "coincidental handoff" limitation measured at scale, now stated in the README.

## 6. Changes in Phase 4

| Change | Reason |
|---|---|
| CSP in the production build | Defence in depth for untrusted log text; GitHub Pages cannot send headers |
| Latin-only font subsets | The interface and data are ASCII; the build drops the unused Cyrillic and Vietnamese files |
| `ruff` 0.17.6 as a dev dependency | Brief §18 "validate code"; bandit rules back the security review |
| Lint fixes (`datetime.UTC`, `collections.abc`, `pairwise`, `zip(strict=True)`, import order) | Behaviour-neutral: expected outputs and the byte-exact dashboard fixture are unchanged |
| Version 1.0.0 | Release. The dashboard fixture was regenerated, and only `engine_version` changed. |
| `scripts/benchmark_engine.py`, `docs/PERFORMANCE.md` | Brief Phase 4 "performance testing" |
| Phone screenshot from the built-in browser at 390 px | Headless Edge has a minimum window width of about 500 px, which made a narrow screenshot render the wrong layout |

No final technical decision from the brief was changed.

## 7. After the owner approves publishing

1. **Create the repository** (public, so GitHub Pages is free and reviewers can read the code), add it as `origin`, and push `main`.
2. **Enable Pages:** set *Settings → Pages → Source* to *GitHub Actions*.
3. **Watch the first CI run.** Fix anything Ubuntu or Python 3.13 reveals.
4. **Open the live URL on desktop and phone.** Add the link and a CI badge to the README.
5. **Tag `v1.0.0`** on the deployed commit.

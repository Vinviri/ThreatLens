# ThreatLens Phase 1 Review

- **Date:** 2026-12-01
- **Scope:** Phase 1, the core detection engine (Sessions 1–9).
- **Method:** the brief's Technical Review Rule (§20). Each dimension was checked by reading the code and by running targeted checks. Every weakness found was fixed, with a test, before Phase 1 was declared done.
- **Result:** 330 tests pass and 1 is skipped. The skipped test needs symlink privileges that Windows does not grant by default; a privilege-free version of the same check passes.

## 1. Acceptance criteria (brief §19, Phase 1)

| Criterion | How it was verified | Result |
|---|---|---|
| The parser processes valid logs | `test_nginx_parser.py`, `test_auth_parser.py` (every field of valid lines). Scenario 1 parses 216 events. | ✅ |
| Invalid logs are recorded | Parse-error cases for every reason code. One bad line never stops a file (`test_one_bad_line_does_not_stop_processing`). In Scenario 1, the TLS handshake line becomes `invalid_request_line`. Valid but out-of-scope lines become `skipped_lines`. | ✅ |
| The four detection rules load | `test_shipped_rules_load`: TL-001…TL-004 with the brief's severity, points, source, ATT&CK and stage. The CLI prints ruleset `rs-ec75abc16c7e`. | ✅ |
| Findings have evidence | `test_evidence_is_complete_and_unmodified`. In `test_evidence_points_to_exact_source_lines`, every evidence item in Scenario 1's JSON matches its source line byte for byte, its SHA-256 matches, and every rule snapshot matches its hash (30 items). | ✅ |
| Actor aggregation works | `test_risk_engine.py`: one actor per IP, including OBSERVED actors with score 0, chronological timelines and numeric IP order. Scenario 1 has 15 actors. | ✅ |
| Risk scoring follows the decisions | The brief's example (20 recon requests → 5). The cap of 3 windows per (actor, rule). A HIGH finding is an alert regardless of score. Escalation at exactly 60, not at 59. The design's worked example scores 30, MEDIUM. | ✅ |
| The JSON is valid | Parsed back in tests. Sorted keys, LF, atomic write. Identical across two runs and across `PYTHONHASHSEED` values, apart from `generated_at`. | ✅ |
| The CLI runs | `threatlens analyze` and `python -m engine.cli analyze`. Exit code 0 on success, 1 with one `error:` line for input problems, 2 for usage errors (`test_pipeline.py`). | ✅ |

Phase 1 also covered campaign correlation (`test_correlation_engine.py`, including the design's Scenario 3 example: 70, STRONG) and Scenario 1 data (`test_scenario_1.py`: reproducible byte for byte; 8 LOW/MEDIUM findings, 0 alerts, 0 campaigns).

## 2. Review by dimension

### Correctness
- **Read through every stage's contract** against design §6 (windows, aggregation, cap, alert precedence, correlation gate, handoff, spanning tree).
- **Probed end to end:**
  - An empty scenario gives a valid report with all totals 0.
  - The output is byte-identical across three hash seeds, so no set ordering leaks into the result.
- **Finding:** none beyond the items below.

### Security
- **No network, process, `eval`, `pickle` or unsafe YAML calls.** Checked with a search over `engine/` and `scripts/`. The only `yaml.load` uses the SafeLoader subclass.
- **Brief §16 checklist:**
  - `safe_load`, regex validation (nesting and backreferences), input, IP and timestamp validation;
  - size limits: logs 50 MB, config 1 MiB, rules 64 KiB, lines 8 KB;
  - atomic output, SHA-256 evidence, safe error messages, no secrets;
  - path validation: scenario file names, output containment.
  - HTML escaping belongs to the dashboard (Phase 3); the JSON keeps raw text, and JSON escapes control characters.
- **Finding S1 (fixed): a symbolic link inside a scenario folder could point the parser at a file elsewhere.** `scenario.yaml` validation only checked the file *name*.
  - Fix: `parsers._scenario_file_path` refuses symlinks and files that resolve outside the folder.
  - Tests: `test_link_check_runs_without_symlink_privileges` (runs on Windows) and `test_symlinked_log_file_is_refused` (runs where symlinks are allowed, for example Linux CI).

### Maintainability
- **Finding M1 (fixed): the same UTC formatting helper existed three times** (detector, correlation, exporter).
  - Fix: one `models.format_utc`, which also refuses non-UTC datetimes. The exporter turns that refusal into `ExportError`.
- **Finding M2 (fixed):** an unused `datetime` import in `correlation_engine.py`, found by a whole-word import scan over `engine/`, `scripts/` and `tests/`.
- **Accepted duplication:** `config.py` and `rule_loader.py` each have small `_mapping` and `_check_keys` validators. They raise different error types with different wording ("config key" vs "rule key"). Merging them would couple configuration loading to rule loading for about 20 lines; this is recorded here instead.
- **Module sizes** range from 66 to 484 lines, each with one responsibility, matching brief §8 (the parser never scores, the loader never detects, the exporter never changes results).

### Performance
Measured on a synthetic input of 110,000 lines (100k Nginx and 10k auth lines; 762 IPs; 3,477 findings):

| Stage | Time |
|---|---:|
| Parse | 2.5 s |
| Detect | 0.9 s |
| Risk | 0.5 s |
| Correlate | 5.1 s |
| Export (build and render) | 9.3 s |
| **Total** | **18.2 s** |

- The scenarios (about 220 lines) take well under a second.
- **Observation P1 (deferred to Phase 4):** the JSON reached 166 MB, because each event appears in `events`, in its actor's timeline and in the global timeline. This is recorded in design §7.
- Correlation is O(actors² × findings per actor²) per target. The 5.1 s above is acceptable for v1.
- The same random data formed one coincidental campaign, which illustrates the documented "coincidental handoff" limitation.

### Edge cases
- **Covered by tests:**
  - Empty files and scenarios, CRLF files, BOM, invalid UTF-8, control characters, over-long lines.
  - Year rollover, DST zones, hostname mismatch, path traversal and Windows device names.
  - Window boundaries (exclusive 300 s dedup, inclusive aggregation timeframe, inclusive 600 s correlation gate).
  - Duplicates not counted toward thresholds, input order and hash seed independence.
- **Added in this review:** `test_empty_scenario_produces_valid_report`.

### False positives
- **Rule content tests:**
  - TL-003 ignores `union-select-shoes`, `how to sleep better`, `benchmarking-databases` and `cats or dogs`.
  - Scenario 1 shows the administrator on `/admin` as a LOW, OBSERVED finding that does not alert.
- **Correlation:** botnet-like noise (several scanners, same host, same 10 minutes) yields only 35-point edges and no campaign.
- **Observation F1 (documented, test planned for Phase 2):** payload signatures of trivial shared queries could add correlation evidence. Recorded in design §7.

### Evidence integrity
- Raw lines are hashed from their original bytes, and `raw_log` is never modified. Findings carry the rule's exact file text and its SHA-256.
- Verified end to end against the source files (see the acceptance table).
- Duplicated lines remain separate evidence (`duplicate_of`) and are never counted toward thresholds.

### Compatibility
- **Python.** Tested on Python 3.11.0 on Windows 11. The regex safety check uses CPython's `re._parser`, a private module that has existed since 3.11; its behaviour is pinned by `test_nested_quantifiers_rejected` and `test_safe_patterns_accepted`. Linux CI comes in Phase 4.
- **Line endings.** `.gitattributes` keeps LF everywhere, and the exporter writes LF on every OS. Committed files contain 0 CR bytes.
- **Interfaces.** Every stage consumes the previous stage's dataclasses unchanged, and the exporter's schema is documented in design §6.7.

## 3. Changes made in this review

| ID | Change | Test |
|---|---|---|
| S1 | Refuse symlinked or escaping scenario log files | `test_link_check_runs_without_symlink_privileges`, `test_symlinked_log_file_is_refused` |
| M1 | One shared `format_utc` replaces three copies | Existing detector, correlation and exporter tests |
| M2 | Remove an unused import | Import scan |
| — | Hash-seed determinism, evidence-vs-source and empty-scenario guarantees made permanent | `tests/integration/test_end_to_end_properties.py` |
| — | Design §6.6 and §7 updated (symlink rule, trivial-query and output-size limitations) | — |

## 4. Carried forward

- **Phase 2:** Scenarios 2 and 3 with their expected outputs; a false-positive test for shared trivial queries (F1); the full negative and regression suite.
- **Phase 3:** HTML-escape all raw text in the dashboard; decide whether the relationship graph helps.
- **Phase 4:** output size (P1); CI on Linux, where the real symlink test runs; README with the limitations in design §7; GitHub Pages deployment.

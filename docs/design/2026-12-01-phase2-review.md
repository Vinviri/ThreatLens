# ThreatLens Phase 2 Review

- **Date:** 2026-12-01
- **Scope:** Phase 2, testing and data generator (sessions P2-1 to P2-3).
- **Result:** 387 tests pass and 1 is skipped. The skipped test uses a real symlink, which Windows does not allow without privileges; a simulated version passes. Engine line and branch coverage is 99%.

## 1. Acceptance criteria (brief §19, Phase 2)

| Criterion | Evidence | Result |
|---|---|---|
| All tests pass | `pytest`: 387 passed, 1 skipped | ✅ |
| Expected outputs match | Three expected files, written by hand from each scenario's design (`tests/fixtures/expected/*.yaml`). `test_expected_outputs.py` compares the engine's results to them exactly, and checks that the generator reproduces the committed scenario files byte for byte. For Scenarios 2 and 3 the expected values were derived before the generator existed, and the engine matched them on the first run. | ✅ |
| Campaign grouping never groups unrelated IPs | Scenario 1: 4 scanners and 1 admin → 0 campaigns (all edges 35). Scenario 3: the unrelated scanner keeps three 35-point POSSIBLE edges and stays out. F1: two scanners sharing `?lang=en` → 35, no campaign. Unit tests: different targets, out-of-window, reversed kill chain, stage-less TL-004 and botnet noise never link. | ✅ |
| Risk scoring can be verified | Every expected file lists each finding's `score_contribution` and each key actor's `risk_score`. Each actor's `score_breakdown` explains its score per rule (Scenario 2: TL-001 5 + TL-004 10 + TL-002 30 = 45). | ✅ |
| Parser edge cases are documented | [`docs/PARSER_EDGE_CASES.md`](../PARSER_EDGE_CASES.md): every edge case, its result and reason code, and the test that pins it (43 test references, all checked to exist), plus what v1 does not support. | ✅ |

## 2. Brief §12 traceability

| §12 item | Where it is tested |
|---|---|
| **A. Unit:** Nginx parser, auth parser | `test_nginx_parser.py`, `test_auth_parser.py`, `test_parse_loop.py` |
| invalid IP, invalid timestamp | parametrized parse-error tests in both parser files |
| YAML loader, rule validation | `test_yaml_utils.py`, `test_rule_loader.py`, `test_config.py`, `test_scenario_config.py` |
| regex matching | `test_detector_matching.py`, TL-003 attack/benign tests in `test_rule_loader.py` |
| aggregation, deduplication | `test_detector.py` (threshold boundaries, windows, duplicates, counter restart) |
| risk calculation | `test_risk_engine.py` |
| campaign correlation | `test_correlation_engine.py` |
| JSON exporter | `test_exporter.py` |
| **B. Integration:** raw log → JSON | `integration/test_pipeline.py`, `integration/test_end_to_end_properties.py` |
| Nginx detection, auth brute force detection, actor aggregation, campaign grouping | `integration/test_expected_outputs.py` (Scenarios 1–3), `integration/test_scenario_1.py`, `integration/test_scenario_3.py` |
| **C. Negative:** normal HTTP requests, benign User-Agent, incomplete records | `test_negative_cases.py` (added in P2-3) |
| invalid log formats, invalid IP | parser parametrized tests |
| malformed YAML | `test_yaml_utils.py`, `test_rule_loader.py::test_invalid_yaml_rejected`, `test_config.py` |
| repeated identical events | `test_parse_loop.py::test_duplicate_lines_point_to_first_occurrence`, `test_detector.py::test_duplicates_*` |
| unrelated IPs, events outside the campaign window | `test_correlation_engine.py` (`test_different_targets_*`, `test_window_boundary`, `test_botnet_like_noise_*`, `test_shared_trivial_query_*`) |
| **D. Regression:** one test per bug | `integration/test_regressions.py` lists all of them. Three tests live there; the others sit next to their feature: symlink (S1), trivial query (F1), cut-off sshd messages (P2-3), LF output. |

## 3. Scenarios (brief §13)

| Scenario | Brief expectation | Result |
|---|---|---|
| 1 Botnet noise | A few LOW/MEDIUM findings, low actor risk, no campaign, false positives controlled | 8 findings (LOW/MEDIUM), 0 alerts, highest score 15, 0 campaigns. The admin on `/admin` is OBSERVED, not alerted. SQL-like search terms raise nothing. |
| 2 Low and slow | Brute-force finding, actor escalation, complete evidence, not everything is an alert | The steady guesser reaches 45 HIGH through three rules. Its two TL-002 findings have 8 and 6 failures as evidence. Recon and User-Agent findings stay OBSERVED. The slow guesser (one attempt every 240 s) is not detected, which documents the blind spot (D4). |
| 3 Coordinated attack | Three actors, at least one campaign, traceable evidence, confidence from the weights, every related actor traceable | 1 campaign of the three IPs, 70 STRONG (A–B 70 handoff, A–C 75 identical payload, B–C 70 handoff). The unrelated scanner is left out. Every member's `campaign_ids` and every forming finding are traced in `test_scenario_3.py`. |

All three generators use fixed seeds and fixed timestamps, write LF, and use only documentation IP ranges.

## 4. Review by dimension (Phase 2 changes)

- **Correctness.** Expected values were derived independently of the engine, so a match is evidence, not a tautology. For Scenarios 2 and 3 they were written before the data existed.
- **False positives.**
  - F1 (a shared trivial query linked actors) was demonstrated and fixed by decision D9 (`payload_evidence`, TL-003 only). A false-positive test now pins it.
  - New negative tests cover eight benign User-Agents, including Googlebot, curl and python-requests, and ten ordinary requests, including SQL-like words.
- **Bugs found in Phase 2:**
  - **P2-3:** a cut-off `Invalid user` sshd line was skipped, while a cut-off `Failed password for root` line was a parse error. The fix matches on whole leading words, and bare `Invalid user`, `Failed password` and `Accepted` are now `invalid_auth_message`. A regression test covers it, and design §6.2 is updated.
  - The F1 fix is described above.
- **Coverage.** Measured once with `coverage` (installed temporarily, not a project dependency): engine 99% lines and branches.
  - The measurement exposed untested validation branches: threshold above 100, negative weight, missing level, confidence above 100, duplicate severities, empty kill chain, non-UTF-8 and oversized config or rule files, an over-long title, a list as a YAML key, a nested quantifier inside an atomic group, and `format_utc`. All of them now have tests.
  - **What remains uncovered** is OS-error handling (unreadable files, a file growing during a read) and defensive checks that validated input cannot reach.
  - Coverage was used to find gaps, not as a target; every added test asserts a specific message or value.
- **Maintainability.**
  - Shared test builders moved to `tests/factories.py`, loaded via `tests/conftest.py`, so unit and integration tests use one set.
  - The projection to the expected-file shape lives in one helper, `tests/integration/expected_outputs.py`.
- **Determinism.** Generator output is pinned byte for byte. Engine output is pinned across runs and hash seeds (Phase 1).
- **Security.** Phase 2 added no new input paths. The generator reads nothing, makes no network calls, and uses only documentation IP ranges, which is checked for Scenario 1.
- **Performance.** The full suite runs in about 3 seconds.

## 5. Decisions recorded in Phase 2

- **D9.** Payload signatures reach correlation only from rules marked `payload_evidence: true` (TL-003). Approved, and recorded in design §5, §6.1, §6.3, §6.5 and §7.

## 6. Carried forward

- **Phase 3 (dashboard):**
  - HTML-escape every raw text field (`raw_log`, `decoded_target`, summaries, rule YAML);
  - one selector for the three scenarios' JSON files;
  - replay driven by event and finding timestamps and `campaign.formed_at`.
- **Phase 4:**
  - output size (each event appears three times in the JSON);
  - Linux CI, where the real symlink test runs;
  - decide whether to add `coverage` as a dev dependency for CI reports;
  - README with design §7 limitations, `DETECTION_RULES.md`, `SAMPLE_INVESTIGATION.md` (Scenario 3 is the natural case), `DATA_SCHEMA.md`, `ARCHITECTURE.md`.

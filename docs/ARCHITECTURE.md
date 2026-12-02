# Architecture

ThreatLens is a **hybrid static pipeline**:

- a Python engine turns raw logs into one JSON document per scenario, offline;
- a static React dashboard renders that JSON.

Nothing runs on a server, so the public demo has no backend to attack, no cold start and nothing to keep alive. The design document records the alternatives that were rejected (a hosted backend, a browser-only engine, building on Wazuh or Elastic) and why: [design §4](design/2026-12-01-threatlens-v1-design.md#4-approaches-considered).

## Pipeline

```mermaid
flowchart LR
    subgraph Inputs
        L1[access.log<br/>Nginx Combined]
        L2[auth.log<br/>syslog sshd]
        S[scenario.yaml<br/>year, timezone, target]
        C[config/threatlens.yaml<br/>thresholds and weights]
        R[rules/*.yaml<br/>TL-001..TL-004]
    end
    subgraph Engine["Engine (Python 3.11+)"]
        P[parsers<br/>strict, validated] --> D[detector<br/>match, dedup, aggregate]
        D --> K[risk_engine<br/>capped score, alert status]
        K --> X[correlation_engine<br/>actor pairs, campaigns]
        X --> E[exporter<br/>atomic JSON]
    end
    L1 & L2 & S --> P
    C --> D & K & X
    R --> D
    E --> J[(analysis_output.json<br/>per scenario)]
    J --> DS[Dashboard<br/>React, static]
    DS --> MD[Incident report .md<br/>built in the browser]
```

CI runs the same pipeline on every push: `scripts/export_dashboard_data.py` analyses each scenario folder and writes `dashboard/public/data/`. The dashboard is then built and published to GitHub Pages. GitHub Pages never runs Python.

## Component responsibilities

| Component | File | Responsibility |
|---|---|---|
| Models | `engine/models.py` | Frozen dataclasses for events, findings, actors, edges and campaigns. They validate UTC timestamps and IPs on construction, and build the deterministic IDs. |
| Configuration | `engine/config.py`, `config/threatlens.yaml` | Loads and validates every threshold, window and weight, plus each `scenario.yaml`. No detection number is hard-coded in the engine. |
| Strict YAML | `engine/yaml_utils.py` | One loader for config, scenarios and rules: `SafeLoader` semantics, duplicate keys rejected, size limits. |
| Parsers | `engine/parsers.py` | Nginx Combined and traditional syslog sshd. Whole-line matches, IP and timestamp validation, and size, length, UTF-8 and control-character checks. A bad line becomes a parse error with a reason code, and one bad line never stops the run. |
| Rule loader | `engine/rule_loader.py` | Validates rule files and checks regex safety. Hashes each rule (snapshot SHA-256) and the whole ruleset (`rs-…`). |
| Detector | `engine/detector.py` | Matches events to rules, groups them into deduplication windows, and runs threshold aggregation. Builds findings with evidence and a readable `detection_reason`. |
| Risk engine | `engine/risk_engine.py` | Capped score per actor, risk level, ALERT or OBSERVED per finding and actor, score breakdown and timeline. |
| Correlation engine | `engine/correlation_engine.py` | Scores actor pairs per target and groups strong edges into campaigns, with explained confidence. |
| Exporter | `engine/exporter.py` | Builds the JSON document (sorted keys, LF) and writes it atomically (temporary file, `fsync`, `os.replace`) inside the output root. |
| CLI | `engine/cli.py` | `threatlens analyze --scenario DIR`. Expected input problems give one `error:` line and exit code 1. |
| Generator | `scripts/generate_scenarios.py` | Writes the three synthetic scenarios byte for byte reproducibly (fixed seeds, documentation IPs only). |
| Export | `scripts/export_dashboard_data.py` | Runs the engine on every scenario and writes the dashboard's data files and `index.json`. |
| Dashboard | `dashboard/src/` | Validated loader, replay model, views, investigation drawer and Markdown report. Details are in the [Phase 3 dashboard design](design/2026-12-01-phase3-dashboard-design.md). |

## Event lifecycle

1. **Read.** A file over 50 MiB is rejected before reading. Lines are read as bytes and hashed (`raw_sha256`) before any decoding.
2. **Screen.** Empty lines are *skipped*. These lines are *parse errors* with a reason code:
   - longer than 8,192 bytes;
   - not UTF-8;
   - containing control characters or a byte order mark.
3. **Parse.** The whole line must match the format.
   - **Nginx:** a validated IP; `$time_local` with its own offset, converted to UTC; a strict request line.
   - **sshd:** year and timezone come from `scenario.yaml`, with year rollover; the hostname must equal the configured target; only `Failed password`, `Accepted …` and `Invalid user` are in scope.
   - Lines from other programs (CRON, systemd) are *skipped* as out of scope, not errors.
4. **Normalize.** One `NormalizedEvent` per line:
   - canonical IP and UTC timestamp;
   - method, path, query and `decoded_target` (percent-decoded up to twice);
   - user agent or username;
   - `payload_signature` (SHA-256 of the decoded query);
   - `event_id` = `evt-` + 16 hex characters of SHA-256 over scenario, file, line number and raw line.
5. **Mark duplicates.** A line identical to an earlier line in the same file gets `duplicate_of`. It stays visible as evidence but is never counted toward a threshold.
6. **Carry the raw line, untouched.** `raw_log` is never modified. The dashboard renders it only as text.

## Finding lifecycle

1. **Match.** Each event is tested against the rules for its log source. Each hit records a readable condition, such as `user_agent contains 'nikto'`.
2. **Window.** Hits are grouped per (source IP, rule, target). The first hit opens a 300 s window and later hits inside it join as evidence. TL-002 instead needs 5 counted failures in a 300 s sliding window; the threshold-crossing event is the detection time.
3. **Finding.** It carries:
   - `finding_id` (`fnd-` + 16 hex characters);
   - the rule's title, severity and ATT&CK mapping;
   - `timestamp`, `first_seen` and `last_seen`;
   - every evidence line (file, line number, raw text, SHA-256);
   - the matched conditions and a `detection_reason` sentence;
   - the full rule YAML with its hash;
   - payload signatures (TL-003 only).
4. **Score.** The risk engine sets `score_contribution`: the rule's points for the first 3 windows of that (IP, rule) pair, and 0 after that.
5. **Status.** ALERT by severity (HIGH, CRITICAL), or ALERT because the actor reached 60. Otherwise OBSERVED.
6. **Correlate.** The finding may become one end of a correlation edge and part of a campaign.
7. **Investigate.** In the dashboard it appears on the time spine, in the actor's timeline and in the drawer. Its evidence ends up in the incident report.

## Risk scoring

- **Actor score** is the sum of `score_contribution` over the actor's findings. Different rules add separately, and one rule adds for at most 3 deduplication windows (design D3: without a cap, one hour of scanning alone reaches CRITICAL).
- **Levels** come from `config/threatlens.yaml`: LOW 0, MEDIUM 20, HIGH 40, CRITICAL 60.
- **Alerts:**
  - HIGH and CRITICAL findings are alerts on their own.
  - An actor at or above 60 escalates all of its findings.
  - Low-risk activity is analysed and shown as OBSERVED, so the analyst is not flooded.
- **`score_breakdown`** lists, per rule: the points, the findings counted, the findings left out by the cap, and the subtotal. Every score can be explained line by line.
- **The score ranks actors for review.** It is not a probability of compromise.

**Example** (Scenario 2): the steady guesser 203.0.113.50 scores TL-001 5 + TL-004 10 + TL-002 2 × 15 = **45, HIGH, ALERT**.

## Campaign correlation

Correlation answers one question: did several IPs act as one team against one host?

1. **Per target.** Only actors with findings on the same target are compared.
2. **Gate.** Two findings from different actors are compared only if their evidence intervals are at most 600 s apart.
3. **Evidence and weights** (`config/threatlens.yaml`):

   | Evidence | Weight | Condition |
   |---|---|---|
   | Same target | 20 | passes the gate |
   | Close in time | 15 | passes the gate |
   | Kill-chain handoff | 35 | the earlier finding's stage is strictly earlier: reconnaissance → initial_access → exploitation |
   | Identical payload | 40 | both findings carry the same payload signature (TL-003 only, D9) |

   Target and time alone reach 35, below the threshold, so being on the same host at the same time is never enough.
4. **Edge.** The best pair score between two actors, capped at 100. Every gated edge is exported, including the weak ones, so the analyst can see why actors were *not* grouped.
5. **Campaign.** Edges of 60 or more are kept, and each connected group of 2 or more actors is a campaign.
6. **Confidence.** The weakest edge needed to keep all members connected: the minimum edge of the maximum spanning tree. Levels: WEAK 0, POSSIBLE 30, STRONG 60, HIGH 80.
7. **Formed at.** The latest detection among the spanning edges' findings. The replay shows a campaign only from that moment.

**Example** (Scenario 3):

| Pair | Evidence | Score |
|---|---|---|
| A 203.0.113.70 ↔ B 198.51.100.90 | A's recon before B's brute force: target + time + handoff | 70 |
| A 203.0.113.70 ↔ C 192.0.2.80 | Both sent the identical SQL injection probe: target + time + payload | 75 |
| B 198.51.100.90 ↔ C 192.0.2.80 | B's brute force before C's exploitation: target + time + handoff | 70 |
| Scanner 192.0.2.99 ↔ each | target + time only, and it started later, so no handoff | 35 |

Spanning tree {A–C 75, B–C 70} gives confidence **70, STRONG**. The scanner is left out.

## Dashboard architecture

- **Data.** It fetches `./data/index.json` and one scenario file, and validates their shape before use. There are no other network requests: fonts are self-hosted and there are no analytics.
- **Replay as of time T.** One clock, a pure reducer with a simulated 3 s per 100 ms tick times the speed, drives every view.
  - `snapshotAt(index, t)` derives what was known at T: visible events, findings and campaigns, and actor scores recomputed with the same capped rules.
  - No detection runs in the browser; it only reveals the engine's results in order.
- **Routing.** The URL hash holds the view, the selected actor or campaign, the scenario and the open finding, so every investigation state is a shareable link.
- **Safety.**
  - Every engine string is rendered as React text; there is no `dangerouslySetInnerHTML`.
  - The production build carries a Content Security Policy that allows scripts, styles, fonts and data from its own origin only.
  - The Markdown report puts raw logs in code fences longer than any backtick run inside them, and escapes all other text.

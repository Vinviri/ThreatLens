# ThreatLens

[![CI](https://github.com/Vinviri/ThreatLens/actions/workflows/ci.yml/badge.svg)](https://github.com/Vinviri/ThreatLens/actions/workflows/ci.yml)

**SOC detection engine and actor-centric investigation platform**, built as a Blue Team portfolio project.

ThreatLens reads raw Nginx access logs and Linux `auth.log`, detects attacks with YAML rules, scores each attacker by source IP, recognises when several IPs act as one team, and lets you replay and investigate the whole incident in a static web dashboard. Every conclusion traces back to the raw log line and the exact rule that produced it.

**Live demo: [vinviri.github.io/ThreatLens](https://vinviri.github.io/ThreatLens/)**. It opens on a phone, tablet or laptop with nothing to install or start.

![ThreatLens dashboard, Scenario 3 overview](docs/images/overview.png)

> All data is synthetic and generated for this project. IP addresses come only from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. No real credentials, logs or drill data are used.

## Contents

- [Motivation](#motivation)
- [What it demonstrates](#what-it-demonstrates)
- [Features](#features)
- [Architecture](#architecture)
- [Tech stack](#tech-stack)
- [Installation and usage](#installation-and-usage)
- [Example detection output](#example-detection-output)
- [Dashboard](#dashboard)
- [Demo walkthrough](#demo-walkthrough)
- [Testing](#testing)
- [Deployment and updating the data](#deployment-and-updating-the-data)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Documentation](#documentation)

## Motivation

A SIEM alert is only useful if an analyst can answer three questions quickly:

1. Who is doing this?
2. What exactly did they do?
3. Are they working alone?

Many tools answer with a score and a severity colour, but no way to check why.

ThreatLens is built the other way round: **explainability first**.

- **Findings** carry their evidence lines, hashes and the rule text that fired.
- **Actor scores** break down rule by rule.
- **Campaigns** state the evidence and weight of every link, and say plainly that confidence is not a probability.

The project also shows what such a system misses. Its scenarios include a blind spot on purpose.

## What it demonstrates

- **Log analysis:** strict parsers for Nginx Combined and syslog sshd. Every rejected line is kept with a reason code.
- **Detection engineering:**
  - four rules with ATT&CK mapping, rationale, limitations and false positives;
  - deduplication windows and threshold aggregation;
  - regex safety checks against catastrophic backtracking.
- **Risk scoring:** a capped, explainable actor score. Alerts fire on severity or on actor escalation; harmless activity is only observed.
- **Threat correlation:** campaign detection from target, timing, kill-chain handoff and identical payloads, with confidence taken from the weakest necessary link.
- **Investigation and reporting:**
  - a chronological replay;
  - an investigation drawer down to the raw log;
  - a Markdown incident report with recommended actions.
- **Engineering discipline:**
  - deterministic output;
  - about 500 tests, including expected results written by hand before the engine ran;
  - untrusted input handled safely;
  - CI/CD;
  - measured performance;
  - documented limitations.

## Features

- **Engine (Python):**
  - Validates IPs, timestamps, file and line size, encoding and control characters.
  - Marks duplicate lines: they are kept as evidence but never counted.
  - Hashes every rule (SHA-256) and the whole ruleset (version ID).
  - Writes JSON atomically, with sorted keys and LF line endings.
- **Rules:**

  | Rule | Detects | Severity | ATT&CK |
  |---|---|---|---|
  | TL-001 | Requests to admin, backup and secret paths | LOW | T1595 |
  | TL-002 | 5+ failed SSH passwords from one IP in 300 s | HIGH | T1110 |
  | TL-003 | SQL injection patterns in the decoded URL | HIGH | T1190 |
  | TL-004 | Offensive tool User-Agents (sqlmap, Nikto, nmap…) | MEDIUM | none, on purpose |

- **Dashboard (React):**
  - **Overview:** totals, actors by risk, campaign and detections.
  - **Actors:** score breakdown, ATT&CK badges, timeline, campaign.
  - **Campaigns:** relationship graph, evidence per link, and links below the threshold.
  - **Parse log:** rejected lines with their reasons.
- **Live replay:**
  - Play, pause, reset and 1×/2×/5× speed on a deterministic simulated clock.
  - The whole dashboard shows the investigation **as of the replay time**.
  - Findings appear only after their evidence does, and campaigns only once formed.
- **Investigation drawer:** finding ID, ATT&CK mapping, why the rule fired, raw evidence with SHA-256, and the exact rule YAML.
- **Incident report export (.md):** executive summary, metadata, actors, timeline, evidence for every alert, ATT&CK mapping, correlation, recommended actions and limitations.
- **Shareable links:** every view, actor, campaign and open finding lives in the URL.
- **Responsive and accessible:**
  - Phone, tablet and desktop layouts.
  - Keyboard navigation and visible focus.
  - Focus returns to where you were when the drawer closes.
  - WCAG AA text contrast.

## Architecture

```mermaid
flowchart LR
    A[access.log<br/>auth.log<br/>scenario.yaml] --> P[Parse<br/>strict, validated]
    P --> D[Detect<br/>YAML rules, dedup,<br/>aggregation]
    D --> R[Score<br/>capped risk,<br/>alert status]
    R --> C[Correlate<br/>actor pairs,<br/>campaigns]
    C --> J[(analysis_output.json)]
    J --> W[Static dashboard<br/>replay, drawer,<br/>report export]
```

The engine runs offline, locally or in CI, and produces one JSON file per scenario. The dashboard is a static site that only reads that JSON: no backend, no database, nothing to keep running. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for components, event and finding lifecycles, risk scoring and correlation.

## Tech stack

| Part | Technology |
|---|---|
| Engine | Python 3.11+, PyYAML (strict safe loading), standard library only otherwise |
| Quality | pytest, ruff (including bandit security rules) |
| Dashboard | React 19, TypeScript, Vite, Tailwind CSS 4, Lucide icons, self-hosted IBM Plex fonts |
| Dashboard tests | Vitest, Testing Library, jsdom |
| CI/CD | GitHub Actions, GitHub Pages |

## Installation and usage

**Requirements:** Python 3.11 or newer; Node.js 22 for the dashboard.

```bash
git clone https://github.com/Vinviri/ThreatLens.git
cd ThreatLens
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

**Analyse a scenario:**

```bash
threatlens analyze --scenario data/scenarios/scenario_3_coordinated_attack
# writes data/output/scenario_3_coordinated_attack/analysis_output.json
```

Options:

- `--config` (default `config/threatlens.yaml`)
- `--rules` (default `rules/`)
- `--output` (default `data/output/`)

Input problems print one `error:` line and exit with code 1.

**Run the dashboard locally:**

```bash
python scripts/export_dashboard_data.py     # analyse every scenario into dashboard/public/data/
cd dashboard
npm ci
npm run dev                                  # http://localhost:5173
```

**Regenerate the synthetic scenarios** (byte-identical output):

```bash
python scripts/generate_scenarios.py
```

| Scenario | Story | Result |
|---|---|---|
| 1 Botnet noise | 30 min of normal traffic, four unrelated scanners, one administrator | 8 low and medium findings, **no alerts, no campaign**. False positives are under control. |
| 2 Low and slow | A Nikto scan and two SSH guessers, one fast and one very slow | 4 findings, 2 alerts. The fast guesser escalates to 45 HIGH. **The slow guesser is not detected:** a documented blind spot. |
| 3 Coordinated attack | Scan + SQL injection probe, SSH brute force with a successful login, sqlmap using the same probe | 3 alerts, **1 campaign of 3 IPs (70, strong)**. The unrelated scanner is left out. |

## Example detection output

One finding from Scenario 3, trimmed. The full schema is in [docs/DATA_SCHEMA.md](docs/DATA_SCHEMA.md).

```json
{
  "finding_id": "fnd-4503242a1459a98b",
  "rule_id": "TL-002",
  "title": "SSH brute force",
  "severity": "HIGH",
  "source_ip": "198.51.100.90",
  "target": "web-server-01",
  "mitre_tactic": "TA0006",
  "mitre_technique": "T1110",
  "timestamp": "2026-12-03T07:06:00Z",
  "status": "ALERT",
  "alert_reason": "severity",
  "score_contribution": 15,
  "detection_reason": "5 events matching TL-002 (event_type equals 'auth_failure') from 198.51.100.90 within 60 s reached the threshold of 5 in 300 s at 2026-12-03T07:06:00Z. 8 events attached as evidence in the 300 s deduplication window.",
  "rule_sha256": "a970470026922665350b2dbcc9b55a10ee5d2b8836974974212763c3dd46c0ae",
  "evidence": [
    {
      "event_id": "evt-433870cd1087b541",
      "source_file": "auth.log",
      "line_number": 2,
      "timestamp": "2026-12-03T07:05:00Z",
      "raw_log": "Dec  3 14:05:00 web-server-01 sshd[8100]: Failed password for root from 198.51.100.90 port 45100 ssh2",
      "raw_sha256": "f4398d7aceab70af8e0a93e5ba35313494b00209784390b2a73328dfb95631f2",
      "duplicate_of": null
    }
  ]
}
```

The campaign that links this actor to two others, as the exported report states it:

> Weakest link needed to connect all 3 actors: 192.0.2.80 <-> 198.51.100.90 scored 70 (same_target, temporal_proximity, kill_chain_handoff). This measures the correlation evidence, not the probability that the actors are the same attacker.

A complete incident report is in [docs/samples/scenario_3_incident_report.md](docs/samples/scenario_3_incident_report.md).

## Dashboard

| Actors | Campaign |
|---|---|
| ![Actor view with score breakdown and timeline](docs/images/actors.png) | ![Campaign view with relationship graph](docs/images/campaign.png) |

| Investigation drawer | Phone |
|---|---|
| ![Investigation drawer with raw evidence](docs/images/investigation.png) | <img src="docs/images/mobile.jpg" alt="Dashboard on a phone" width="260"> |

## Demo walkthrough

A three-minute tour of Scenario 3, also written out in [docs/SAMPLE_INVESTIGATION.md](docs/SAMPLE_INVESTIGATION.md):

1. **Open the [demo](https://vinviri.github.io/ThreatLens/).** Choose *Coordinated attack*. The Overview shows 3 alerts and one campaign of three IPs.
2. **Replay it.** Reset, then play at 5×. Watch reconnaissance, the brute force and sqlmap appear in order. The campaign forms at **07:08:20**, when the last piece of evidence lands.
3. **Open the brute force** (TL-002, 198.51.100.90). Read why it fired, the 8 raw log lines with hashes, and the rule YAML. On the actor's timeline, a **successful login as `webadmin`** follows.
4. **Open Campaigns.** Two links are kill-chain handoffs (recon → brute force → exploitation). One is an identical SQL injection payload. The unrelated scanner's links score 35, below the threshold, so it stays out.
5. **Export the incident report.** The summary leads with the compromised account, and the actions include rotating its credentials.

## Testing

```bash
pytest                         # engine: unit, integration, negative, regression, expected outputs
ruff check .                   # lint, including bandit security rules
cd dashboard && npm test       # dashboard: replay model, views, drawer, report, routing, loader
npm run build                  # type-check and production build
```

- **Engine: 393 tests.** Parsers and every parse-error reason, rule loading and regex safety, detection windows and thresholds, risk, correlation, export and the CLI.
  - Negative and false-positive cases.
  - One regression test per bug found.
  - Expected outputs for all three scenarios, written by hand from each scenario's design.
- **Dashboard: 107 tests.** One test for each of the ten replay requirements in the brief, plus views, drawer, hostile-input rendering, report escaping, download and routing.
- **Performance:** `python scripts/benchmark_engine.py` (results in [docs/PERFORMANCE.md](docs/PERFORMANCE.md)). About 100,000 log lines in under 20 s. The dashboard replays a 10,000-line scenario at under 1 ms per tick.

## Deployment and updating the data

GitHub Pages serves only static files and **cannot run the Python engine**. The workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) therefore does the work:

1. **On every push and pull request:**
   - lint and test the engine on Python 3.11 and 3.13;
   - type-check, test and build the dashboard.
2. **On a push to `main`, after both pass:**
   - run `scripts/export_dashboard_data.py`, which analyses every folder in `data/scenarios/` into `dashboard/public/data/`;
   - build the dashboard with that data;
   - publish `dashboard/dist` to GitHub Pages.

**To change or add a dataset:**

1. Edit `scripts/generate_scenarios.py`, or add a scenario folder with `scenario.yaml`, `access.log` and `auth.log` under `data/scenarios/`.
2. Run `python scripts/generate_scenarios.py`, then `pytest`. Update `tests/fixtures/expected/` only if the change in results is intended.
3. Preview locally with `python scripts/export_dashboard_data.py` and `npm run dev`.
4. Push to `main`. CI regenerates the JSON and redeploys.

The generated JSON is not committed. `base: "./"` keeps every asset and data path relative, so the site works under any Pages sub-path.

**One-time setup for a fork:** in the repository settings, set *Pages → Build and deployment → Source* to **GitHub Actions**.

## Limitations

ThreatLens v1 is deliberately small. These limits are part of the design, not hidden bugs:

- **Low-and-slow blind spot.** Fewer than 5 SSH failures per 300 s are not detected by TL-002. Scenario 2 demonstrates it.
- **Coincidental handoff.** In noisy internet-facing traffic, unrelated bots can reach target + time + handoff = 70 and be grouped. The benchmark shows this at scale. Correlation is designed for an incident window, not for days of internet noise.
- **IP-based actors.** Shared or NATed IPs merge different people; rotating IPs split one attacker.
- **Pattern-based detection.** Obfuscated SQL injection (`UNION/**/SELECT`), injection in POST bodies, and changed User-Agents evade the rules. A match is an attempt, not proof of compromise.
- **Success after failures has no rule.** A brute force followed by `Accepted password` is visible on the timeline and highlighted in the incident report, but raises no finding (T1078 is on the roadmap).
- **Payload evidence only from TL-003.** Identical reconnaissance probes do not link actors. This trades some recall for avoiding false campaigns from trivial shared queries.
- **Strict parsing.** Malformed request lines, often sent by scanners, are parse errors. Only Nginx Combined and traditional syslog sshd are supported (no ISO-8601 syslog, journald, Apache or Windows logs).
- **Scale.** The output grows by about 1.8 KB per log line, so the dashboard is comfortable up to about 10,000 lines per scenario (see [PERFORMANCE.md](docs/PERFORMANCE.md)).
- **The online demo shows the bundled scenarios only.** Visitors cannot upload logs; that is intentional, so the public site never receives real data.
- **The numbers are not probabilities.** The risk score ranks actors for review. Campaign confidence measures correlation evidence.
- **Synthetic data only.**

## Roadmap

- **More rules:**
  - TL-005, a successful login after a brute force (T1078 Valid Accounts);
  - distributed brute force (many IPs, one account).
- **More log formats:** ISO-8601 syslog, journald and Apache.
- **Correlation that resists noise:** weigh how common an activity is across all actors before treating it as a handoff.
- **Compact or split output** for inputs above 10,000 lines.
- **Rule interoperability:** export to and import from Sigma.

## Documentation

| Document | Content |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline, components, event and finding lifecycles, risk scoring, correlation |
| [DETECTION_RULES.md](docs/DETECTION_RULES.md) | Each rule's logic, ATT&CK mapping, severity, points and false positives |
| [DATA_SCHEMA.md](docs/DATA_SCHEMA.md) | Event, finding, actor, campaign and JSON output schema |
| [SAMPLE_INVESTIGATION.md](docs/SAMPLE_INVESTIGATION.md) | Scenario 3 from raw log to incident report |
| [PERFORMANCE.md](docs/PERFORMANCE.md) | Engine and dashboard measurements |
| [PARSER_EDGE_CASES.md](docs/PARSER_EDGE_CASES.md) | Every parser edge case and the test that pins it |
| [PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md) | The original project brief |
| [design/](docs/design/) | The design (decisions D1–D9), session plans and phase reviews |

## License

[MIT](LICENSE). The synthetic datasets are part of the project and carry the same license.

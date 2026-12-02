# Performance

ThreatLens is built for incident-sized inputs: one scenario is minutes to hours of logs from one host. This page measures how far that stretches, and where it stops.

All numbers come from a Windows 11 laptop running Python 3.11. They show orders of magnitude and growth, not guarantees.

## Engine

**Method.** `scripts/benchmark_engine.py` generates a deterministic synthetic scenario of N lines (seed 4242, one line per simulated second) in a temporary folder, then times every engine stage. Nothing is written to the repository.

The traffic is:

- **80 % Nginx:** ordinary browsing, plus reconnaissance, SQL injection probes and tool User-Agents from 203.0.113.0/24;
- **20 % auth.log:** failed and accepted SSH logins, and CRON lines that are out of scope.

```
python scripts/benchmark_engine.py                      # 1k, 10k, 50k, 100k lines
python scripts/benchmark_engine.py --lines 20000 --memory
```

**Results:**

| Lines | Events | Findings | Actors | Parse s | Detect s | Risk s | Correlate s | Export s | Total s | Lines/s | JSON MB | gzip MB |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1,000 | 961 | 27 | 433 | 0.05 | 0.01 | 0.01 | 0.00 | 0.11 | 0.24 | 4,139 | 1.9 | 0.16 |
| 10,000 | 9,612 | 284 | 620 | 0.23 | 0.06 | 0.04 | 0.06 | 0.94 | 1.34 | 7,435 | 18.2 | 1.50 |
| 50,000 | 48,005 | 1,510 | 707 | 1.15 | 0.30 | 0.17 | 0.91 | 4.91 | 7.45 | 6,709 | 90.0 | 7.55 |
| 100,000 | 96,015 | 3,100 | 708 | 2.97 | 0.70 | 0.44 | 3.49 | 11.25 | 18.89 | 5,295 | 177.0 | 15.30 |

**What it shows:**

- **Parsing, detection and risk scale linearly.** 100,000 lines take under 5 seconds for all three.
- **Correlation grows faster than linearly.** It compares pairs of findings on the same target within the 600 s gate, so the cost rises with the number of findings per window. It went from 0.06 s at 10,000 lines to 3.49 s at 100,000.
- **Export dominates, and so does output size.** Each log line adds about 1.8 KB of JSON:
  - the normalized event (about 0.8 KB, including the raw line and its hash);
  - one short reference in its actor's timeline and one in the global timeline (about 0.2 KB each);
  - indentation.

  The duplicated timeline references cost about a quarter of the file. Removing them would change the brief's §11 output structure for little gain, so v1 keeps them.
- **The benchmark merges every attacker into one campaign.** Its random attackers all hit one target within minutes, mixing reconnaissance and SQL injection. Same target + close in time + kill-chain handoff gives 70 points, above the threshold of 60. This is the "coincidental handoff" limitation (README, Limitations) at scale: correlation is designed for an incident window, not for days of noisy internet traffic.

## Dashboard

**Production build (`npm run build`):**

| Asset | Raw | gzip |
|---|---|---|
| JavaScript (React, app) | 279 KB | 85 KB |
| CSS | 19 KB | 5 KB |
| Fonts (IBM Plex Sans and Mono, Latin, 400 and 500) | 4 woff2 files, loaded on use | |
| Scenario data (3 scenarios + index) | 740 KB | 84 KB |

**Large input.** A 10,000-line export (18 MB of JSON, 1.4 MB gzipped as served by `vite preview`) was loaded into the production build:

| Measure | Result |
|---|---|
| Switching to the scenario (download, validation, first render) | about 1.1 s |
| JSON parse and validation (Node, same file) | 44 ms |
| Building the replay index | 15 ms |
| One replay snapshot (`snapshotAt`, 9,612 events) | 0.88 ms, against a 100 ms tick |
| Switching tabs | 35–264 ms (Campaigns is the slowest: a graph of 600+ actors) |
| CSP violations, console errors | none |

**What it shows:** the replay model is not the limit; the size of the JSON download is. The dashboard is comfortable up to about 10,000 log lines per scenario. At 100,000 lines (177 MB) a browser would struggle. Larger inputs would need a different output format, such as compact or split files, which is on the roadmap rather than in v1.

## Limits that protect the engine

From `config/threatlens.yaml`:

- `max_file_size_bytes: 52428800`: log files over 50 MiB are rejected before reading.
- `max_line_length: 8192`: longer lines become parse errors, which also bounds regex work per line.
- `max_rule_pattern_length: 512`: rule regexes are short. Nested quantifiers and backreferences are rejected at load time, so no rule can backtrack catastrophically.

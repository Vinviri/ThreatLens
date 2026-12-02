# Sample Investigation: Scenario 3, Coordinated Attack

This walkthrough follows one investigation from raw log lines to the exported incident report. It is the investigation the demo is built around. Every value below comes from the engine's output for `data/scenarios/scenario_3_coordinated_attack`. Nothing is hand-edited.

> All data is synthetic. IPs come from the documentation ranges (RFC 5737). Times in the logs are Asia/Jakarta (+07:00); the engine and dashboard use UTC.

## 1. The raw evidence

Thirty minutes of logs from `web-server-01`: 85 parsed events, plus 2 CRON lines that are out of scope.

**access.log**, a scanner probing sensitive paths with Nikto, then trying one SQL injection probe:

```text
203.0.113.70 - - [03/Dec/2026:14:00:00 +0700] "GET /admin HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000003)"
203.0.113.70 - - [03/Dec/2026:14:00:20 +0700] "GET /.env HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000003)"
...
203.0.113.70 - - [03/Dec/2026:14:02:00 +0700] "GET /products?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 200 5120 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000003)"
```

**auth.log**, a different IP guessing SSH passwords every 15 seconds, then getting in:

```text
Dec  3 14:05:00 web-server-01 sshd[8100]: Failed password for root from 198.51.100.90 port 45100 ssh2
Dec  3 14:05:15 web-server-01 sshd[8101]: Failed password for invalid user admin from 198.51.100.90 port 45101 ssh2
...
Dec  3 14:06:45 web-server-01 sshd[8107]: Failed password for webadmin from 198.51.100.90 port 45107 ssh2
Dec  3 14:07:00 web-server-01 sshd[8108]: Accepted password for webadmin from 198.51.100.90 port 45108 ssh2
```

**access.log** again, a third IP running sqlmap with the **same** probe, then extraction and time-delay payloads:

```text
192.0.2.80 - - [03/Dec/2026:14:08:20 +0700] "GET /products?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 200 2403 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
192.0.2.80 - - [03/Dec/2026:14:08:40 +0700] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 3182 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
192.0.2.80 - - [03/Dec/2026:14:09:00 +0700] "GET /products?id=1%20AND%20SLEEP(5) HTTP/1.1" 200 3686 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
```

A few minutes later, an unrelated zgrab scanner (192.0.2.99) touches the server too.

## 2. What the engine concludes

```text
$ threatlens analyze --scenario data/scenarios/scenario_3_coordinated_attack
scenario: scenario_3_coordinated_attack (Coordinated attack)
ruleset: rs-ff069d434810
events: 85  parse errors: 0  skipped lines: 2
findings: 8  alerts: 3
actors: 10  campaigns: 1
```

| Actor | Findings | Score | Status |
|---|---|---|---|
| 203.0.113.70 (A) | TL-001 recon (5), TL-004 Nikto (10), TL-003 SQLi probe (30) | 45 HIGH | ALERT |
| 192.0.2.80 (C) | TL-004 sqlmap (10), TL-003 SQLi, 3 payloads (30) | 40 HIGH | ALERT |
| 192.0.2.99 (scanner) | TL-004 zgrab (10), TL-001 recon (5) | 15 LOW | OBSERVED |
| 198.51.100.90 (B) | TL-002 SSH brute force (15) | 15 LOW | ALERT (HIGH severity) |

Two details show the scoring working as designed:

- B scores only 15 but is an **ALERT**, because a brute force is HIGH severity on its own.
- The scanner scores the same 15 but stays **OBSERVED**: reconnaissance and a tool User-Agent are worth looking at, not worth paging someone for.

## 3. Investigating in the dashboard

![Overview of Scenario 3](images/overview.png)

1. **Overview.**
   - The replay sits at the end of the scenario.
   - The stat strip shows 85 events, 8 findings, 3 alerts, 10 actors and 1 campaign.
   - "Actors by risk" puts A and C on top. The campaign panel already shows three IPs linked at 70, strong.
2. **Replay.**
   - Press reset, then play at 5×. The time spine fills up in order:
     - A's reconnaissance (07:00 UTC) and its probe (07:02);
     - B's brute force (07:06);
     - C's sqlmap run.
   - The campaign appears only at **07:08:20**, the moment C's SQL injection finding completes the evidence. Before that, the Campaigns view says when it will form.
3. **The brute force.** Open TL-002 for 198.51.100.90 from the time spine or the actor's page.

   ![Investigation drawer for the SSH brute force](images/investigation.png)

   The drawer shows:
   - **Why it fired:** 5 failures within 60 s reached the threshold of 5 in 300 s at 07:06:00; 8 lines attached as evidence.
   - Every evidence line with its file, line number and SHA-256.
   - The exact rule YAML used, with its hash.

   B's **timeline** on the Actors view continues past the finding: `auth_success for user webadmin` at 07:07:00. No v1 rule raises a finding for success after failures, which is a documented limitation. The analyst sees it on the timeline, and the incident report calls it out.
4. **The campaign.** Open the Campaigns view.

   ![Campaign view](images/campaign.png)

   | Link | Evidence | Score |
   |---|---|---|
   | 192.0.2.80 ↔ 203.0.113.70 | same target +20, close in time +15, **identical payload +40** (the same `' OR '1'='1` probe) | 75 |
   | 192.0.2.80 ↔ 198.51.100.90 | same target +20, close in time +15, **kill-chain handoff +35** (brute force, then exploitation) | 70 |
   | 198.51.100.90 ↔ 203.0.113.70 | same target +20, close in time +15, kill-chain handoff +35 (recon, then brute force) | 70 |
   | 192.0.2.99 ↔ each member | same target +20, close in time +15 only | 35 |

   - The confidence is the weakest link needed to connect all three: **70, strong**. It measures the evidence, not the probability that one person is behind all three IPs.
   - The scanner is drawn with dotted links below the threshold and is **not** grouped. It arrived after the others, so there is no handoff, and it sent no SQL injection payload.

## 4. The incident report

"Export incident report" in the drawer, or "Export report" in the header, saves a Markdown file built entirely in the browser. The committed example is [samples/scenario_3_incident_report.md](samples/scenario_3_incident_report.md), generated from the same data with a fixed creation time.

Its sections:

1. **Executive summary.** Counts, the campaign and the highest-risk actors. It also states the urgent fact: *"After its brute force, 198.51.100.90 logged in as `webadmin` at 07:07:00 UTC."*
2. **Incident metadata.** Scenario, target, time range, ruleset `rs-ff069d434810`, engine version, generated and created times.
3. **Affected actors.** Score, level, status, findings and campaign for each actor.
4. **Timeline of findings.**
5. **Detection evidence** for each of the 3 alerts: finding ID, ATT&CK, risk contribution, why it fired, rule hash, and every raw log line in a code fence with its SHA-256.
6. **ATT&CK mapping.**
   - T1110 for TL-002 from 198.51.100.90.
   - T1190 for TL-003 from 203.0.113.70 and from 192.0.2.80.
   - T1595 for TL-001 from 203.0.113.70 and from 192.0.2.99.
   - The note on why TL-004 has no technique.
7. **Correlation findings.** The campaign, its reason and its links, plus the 3 links below the threshold that explain why the scanner was left out.
8. **Recommended defensive actions:**
   - restrict sensitive paths;
   - SSH keys and rate limiting;
   - parameterised queries and a review of database logs;
   - confirm whether scans were authorised;
   - block the campaign members together;
   - **rotate the `webadmin` credentials and review that session.**
9. **Limitations.** Synthetic data, pattern-based rules; the score is a ranking and the confidence is not a probability.

## 5. What a reviewer can verify

- **Every number traces back to a line.** Findings list their evidence lines and hashes. Actors list their score per rule. Campaigns list the evidence and weight behind each link.
- **The result was predicted.** Scenario 3's expected output (`tests/fixtures/expected/scenario_3_coordinated_attack.yaml`) was written by hand from the scenario design, before the engine ran on it. `pytest` checks the engine against it on every CI run.
- **It reproduces.** `python scripts/generate_scenarios.py` regenerates the same log bytes, and the engine gives the same JSON apart from `generated_at`.

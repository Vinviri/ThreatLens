# ThreatLens v1.0 — Design

- **Date:** 2026-12-01
- **Status:** Approved by the project owner on 2026-12-01: decisions D1–D9 and Section 6 (D9 added in Phase 2). Two follow-ups (TL-004 `mitre_tactic`/`attack_stage` are `null`; duplicates do not count toward aggregation) were confirmed the same day.
- **Source brief:** [`docs/PROJECT_BRIEF.md`](../PROJECT_BRIEF.md). This document does not replace the brief. Where it differs, Section 4 states the change and the reason. Where the brief is silent, Section 5 states the decision taken.

---

## 1. Intent

ThreatLens is a Blue Team portfolio project. It shows that its author understands log analysis, detection engineering, risk scoring, MITRE ATT&CK mapping, threat correlation, actor-centric investigation and incident reporting, and can explain every result from evidence.

The audience is recruiters and interviewers for SOC / Blue Team roles. They should be able to open a public link, explore an investigation without installing anything, and trace any conclusion back to the raw log line and the rule that produced it.

Priorities, in order: engineering correctness, explainability, reproducibility, investigation quality. Feature count comes last.

## 2. Goals, non-goals, anti-goals

**Goals**

- A Python engine that turns raw Nginx access logs and Linux `auth.log` into findings, alerts, actors and campaigns, with traceable evidence, in one JSON file per scenario.
- A static React dashboard, deployed on GitHub Pages, that visualises that JSON, replays it chronologically and exports a Markdown incident report.
- Three reproducible synthetic scenarios with explicitly defined expected results, verified by pytest.

**Non-goals (v1)**

- Real-time ingestion, log shipping, a backend API, a database, Elasticsearch.
- Machine learning or AI-based detection.
- Log formats other than Nginx Combined and traditional syslog `auth.log` (sshd).
- Uploading logs through the public demo.

**Anti-goals** (the project fails if any of these happen, even if it runs)

- A result that cannot be traced to raw log lines and a rule snapshot.
- Claims the evidence does not support: risk score presented as a probability of compromise, campaign confidence presented as the probability that actors are the same, ATT&CK techniques forced onto weak evidence, or claims that the rules catch every SQL injection or brute force.
- Non-deterministic analysis output (other than `generated_at`).
- Any real data: real credentials, real public IPs, or data from the author's internship or any drill environment.

## 3. Constraints

All constraints in brief §3 apply unchanged: synthetic data only, no external network calls, no scanning of public systems, no real credentials, IPs only from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, Python ≥ 3.11, no database or Elasticsearch, static frontend on GitHub Pages, YAML rules, traceable evidence, deterministic output, no ML.

## 4. Approaches considered

| Approach | Summary | Trade-off | Decision |
|---|---|---|---|
| **A. Python engine + static dashboard ("Hybrid Static Pipeline")** | Python produces JSON offline; React renders it; hosted on GitHub Pages. | Instant, free, nothing to attack or keep running; visitors cannot upload their own logs online. | **Chosen.** Best fit for "online demo with no waiting", Blue Team focus, and 1–3 h/day. |
| B. Hosted backend (FastAPI + DB) + dashboard | Server parses uploaded logs. | Free tiers sleep (about 1 minute cold start); an upload endpoint that parses untrusted files is its own attack surface and may receive real personal data. | Rejected. |
| C. Engine in TypeScript, running in the browser | Static hosting, uploads processed locally. | Engine not in Python, the common language of security tooling; browser memory limits. | Rejected. |
| D. Build on Wazuh / Elastic | Custom decoders and rules on an existing SIEM. | Public demo needs a paid server (about 4 GB RAM or more) and an exposed SIEM dashboard; demo reduces to screenshots. | Rejected. |

## 5. Changes to the brief

Each change below was proposed with its reason and approved by the project owner on 2026-12-01, unless marked *(confirm)*.

| ID | Brief section | Brief says | Change | Reason |
|---|---|---|---|---|
| D1 | §5, §13 | One `.log` file per scenario | One **folder** per scenario containing `access.log`, `auth.log`, `scenario.yaml` | Scenario 3 mixes two formats. A single file would force the parser to guess the format of each line, which contradicts the strict parser (§4C). `auth.log` also needs year, timezone and target from a dataset configuration (§4C). |
| D2 | §11 | `data/output/analysis_output.json` | `data/output/<scenario_id>/analysis_output.json` | Phase 3 requires selecting among three scenarios (§19). The file name stays `analysis_output.json`. |
| D3 | §4A | "Capped accumulation" (cap not defined) | Each (actor, rule) pair contributes risk points for at most `max_windows_per_rule` deduplication windows; default **3**, set in `config/threatlens.yaml` | Without a cap, one scanner active for an hour reaches CRITICAL from reconnaissance alone (12 windows × 5 points = 60). The brief's example (20 recon requests in one window → 5 points) is unchanged. |
| D4 | §13 | Scenario 2: failures spread over minutes, and aggregation triggers brute force | Scenario 2 has **two** brute-force actors: one fast enough to trigger TL-002, one truly slow that does not trigger it. The slow one is documented as a blind spot. | TL-002 requires 5 failures in 300 s. Truly low-and-slow activity (for example one attempt every 4 minutes) never meets that threshold. Showing this honestly is better than a scenario name that contradicts the rule. |
| D5 | §7 | Every rule has `mitre_tactic` and `mitre_technique` | Both may be `null`, with a required `mitre_note` explaining why. TL-004 uses `null` for `mitre_tactic`, `mitre_technique` and `attack_stage` (follow-up confirmed 2026-12-01). | A tool User-Agent is evidence of tooling, not of one technique: most listed tools are scanners, but `sqlmap` is exploitation tooling. The technique comes from co-occurring findings (for example TL-003). A `null` `attack_stage` keeps TL-004 out of kill-chain handoff, so a User-Agent alone cannot link two actors. |
| D6 | §7 | Rule fields listed | Additional rule fields: `mitre_note`, `description`, `rationale`, `limitations`, `false_positives`, and optional `aggregation` | §7 requires each rule to document why it exists, its limits and its false positives. Keeping that next to the detection logic stops the two drifting apart. `docs/DETECTION_RULES.md` summarises it. |
| D7 | §11 | `parse_errors` only | Adds `skipped_lines` and `summary.total_skipped_lines` | A real `auth.log` is mostly lines from other programs (CRON, systemd) or unsupported sshd messages. Those lines are valid, just out of scope; counting them as parse errors would hide real errors. |
| D8 | §5 | Directory structure | Adds `engine/config.py`, `engine/yaml_utils.py`, `config/threatlens.yaml`, `scripts/generate_scenarios.py`, `docs/PROJECT_BRIEF.md`, `docs/design/` | All thresholds must be configurable (§4A, coding standards). `config.py` loads both the engine settings and each `scenario.yaml` (`load_scenario`), because both are configuration and share the same strict validation helpers. `yaml_utils.py` is the one strict YAML loader shared by config, scenario and rule loading: `safe_load` semantics plus rejection of duplicate keys, which PyYAML otherwise resolves silently by keeping the last value. §13 asks for a generator but gives no location; it is not part of the engine, so it goes under `scripts/`. |
| D9 | §4B, §7 | Shared payload signature: identical payloads link actors | Only findings of rules marked `payload_evidence: true` (TL-003) carry payload signatures into correlation; the rule field is optional, boolean, nginx-only. Approved 2026-12-01 (Phase 2, option A). | Phase 1 review item F1: two unrelated scanners that both requested `/admin?lang=en` became a 75-point STRONG campaign, because TL-001 carried the signature of every query in its evidence. A reconnaissance hit says nothing about a payload. Events keep `payload_signature` for investigation. |

## 6. Decisions where the brief is silent

These follow the proposals accepted on 2026-12-01.

### 6.1 Event model

Every source line becomes one `NormalizedEvent` (brief §6) with these additional fields:

| Field | Meaning |
|---|---|
| `query` | Raw query string, or `null`. `path` holds the path only. |
| `decoded_target` | `path` + `query`, percent-decoded (at most 2 rounds, to catch double encoding), used by content rules. |
| `raw_sha256` | SHA-256 of the original line bytes (without the line terminator). |
| `source_file`, `line_number` | Where the line came from. |
| `duplicate_of` | `event_id` of the first earlier line in the same file with the same `raw_sha256`, else `null`. |

- **`event_id`** = `evt-` + the first 16 hex characters of SHA-256 over `scenario_id`, `source_file`, `line_number` and the raw line. It is stable across runs, and two identical lines still get distinct IDs; `raw_sha256` shows that they are duplicates.
- **Duplicates** are kept as events and as evidence, but they are **not counted** toward aggregation thresholds, so a log line delivered twice cannot manufacture a brute force (follow-up confirmed 2026-12-01).
- **`payload_signature`** = SHA-256 of the decoded query string, lowercased, for HTTP requests that have a query; `null` otherwise. Every such event keeps it for investigation, but correlation only sees the signatures carried by findings of `payload_evidence` rules (D9). Ordinary shared queries such as `?page=1` or `?lang=en` therefore cannot link actors.
- `raw_log` is never modified. The dashboard renders it as text, never as HTML.

### 6.2 Parsers (strict)

**Common**

- Files larger than `limits.max_file_size_bytes` are rejected before reading. Lines longer than `limits.max_line_length` (default 8192 bytes) become parse errors.
- Lines are read as bytes. `raw_sha256` is computed on the original bytes. A line that is not valid UTF-8 becomes a parse error, stored with backslash escapes.
- Empty or whitespace-only lines are recorded as `skipped_lines` (reason `empty_line`).
- Lines containing control characters (C0 range including TAB, and DEL) are parse errors (`control_characters`). Nginx itself writes such bytes as `\xHH`, and rejecting them keeps terminal and HTML output safe downstream.
- A line starting with a UTF-8 byte order mark is a parse error (`byte_order_mark`) with a message that says so, instead of a confusing downstream error such as an invalid IP.
- One bad line never stops the run.
- Each parse error records `source_file`, `line_number`, a stable `reason` code, `raw_log`, and a human-readable `detail`. Over-long lines are stored truncated, with `...[truncated N bytes]`.
- Common reason codes: `line_too_long`, `invalid_utf8`, `control_characters`, `byte_order_mark`.

**Nginx Combined** (`$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`)

- The whole line must match. The IP is validated with `ipaddress`. `$time_local` is parsed with a fixed English month table (independent of system locale) and its own UTC offset, then converted to UTC.
- The request line must be `METHOD SP origin-form-target SP HTTP/x.y`, where the method is `[A-Z]{1,16}` and the target starts with `/`. Anything else (TLS bytes on an HTTP port, `"-"`, absolute-form proxy requests, lowercase methods) is a parse error in v1, documented as a limitation.
- `target` comes from `scenario.yaml`, because the format has no host field.
- Field rules:
  - `source_ip` is stored in canonical form (`str(ipaddress.ip_address(...))`), so `2001:DB8:0:0::1` and `2001:db8::1` are the same actor. `raw_log` keeps the original text.
  - `$remote_user` maps to `username`. A User-Agent or user of `-` maps to `null`, because Nginx writes `-` for "absent".
  - `$status` must be 100–599. `$body_bytes_sent` must be a number. `$http_referer` is validated but not stored.
  - `path` is the request target before the first `?`. `query` is everything after it, `""` for a bare `?`, or `null` when there is no `?`.
  - `decoded_target` applies 2 rounds of percent-decoding. `+` becomes a space only in the query. Malformed escapes such as `%zz` are left as they are, and bytes that are not valid UTF-8 become U+FFFD. Decoding can produce control characters (for example from `%00`), so consumers must treat the field as untrusted text.
  - `payload_signature` = SHA-256 of the decoded query, lowercased, when the query is non-empty.
- Reason codes: `invalid_format`, `invalid_ip`, `invalid_timestamp`, `invalid_request_line`, `invalid_status`.
- The line pattern uses anchored, negated character classes with no nested quantifiers. A check on adversarial 8 KB lines took under 0.1 ms per line.

**auth.log (traditional syslog)** (`Mmm dd HH:MM:SS host program[pid]: message`)

- The day field is two characters and space-padded (`Dec  1`). `Dec 1` with a single space is a format error.
- Year and timezone come from `scenario.yaml` (IANA name, for example `Asia/Jakarta`; the `tzdata` package supplies the database on Windows).
- **Year rollover.** If the month goes backwards (December → January), the year is incremented. Every line with a valid timestamp counts for this, including skipped lines and lines from the wrong host, because they are part of the same chronological file. Lines with invalid timestamps do not change the state. The rule assumes the file is in chronological order across month boundaries. Ambiguous local times at a DST change resolve to the first occurrence (`fold=0`).
- **Order of checks**, each with its reason code:
  1. Syslog header (`invalid_format`).
  2. Timestamp (`invalid_timestamp`).
  3. Hostname equals target (`hostname_mismatch`).
  4. A program other than `sshd` is skipped (`unsupported_message`).
  5. An sshd message that begins with the words `Failed password`, `Accepted` or `Invalid user` (or consists only of them, when cut short) must match its full pattern, including port 1–65535 (`invalid_auth_message`). Any other sshd message is skipped (`unsupported_message`). Before Phase 2 the prefixes ended in a space, so a bare `Invalid user` was skipped; it is now a parse error, with a regression test.
  6. IP (`invalid_ip`).
- A message that starts like a supported one but does not match (for example an empty username, or `Accepted keyboard-interactive/pam`) is a parse error rather than a skipped line. It is security-relevant and should be visible, not silently ignored.
- A username containing spaces cannot be parsed unambiguously and becomes `invalid_auth_message`.
- The syslog hostname must equal the `target` configured for the file; otherwise the line is a parse error. This prevents silently mixing hosts.
- Supported sshd messages:

  | Message | `event_type` |
  |---|---|
  | `Failed password for [invalid user ]<user> from <ip> port <n> ssh2` | `auth_failure` |
  | `Accepted password\|publickey for <user> from <ip> port <n> ssh2` | `auth_success` |
  | `Invalid user <user> from <ip>[ port <n>]` | `auth_invalid_user` |

- `auth_invalid_user` is not counted by TL-002, because sshd logs it next to the matching `Failed password` line; counting both would double-count.
- Other programs (CRON, systemd) and other sshd messages (`Connection closed`, `pam_unix(...)`) are `skipped_lines` (reason `unsupported_message`).
- The syslog header pattern was checked on adversarial lines up to 16 KB: matching time grows linearly (about 0.35 ms at the 8 KB line limit).
- Unsupported formats (ISO-8601 syslog timestamps, journald export, Windows event logs) are listed in the README as not supported.

### 6.3 Rules

```yaml
id: TL-001
title: Sensitive endpoint reconnaissance
severity: LOW            # LOW | MEDIUM | HIGH | CRITICAL
risk_points: 5
log_source: nginx        # nginx | auth
mitre_tactic: TA0043     # or null with mitre_note
mitre_technique: T1595
mitre_note: null
attack_stage: reconnaissance   # a value from correlation.kill_chain_order, or null
payload_evidence: false        # optional; true only for rules whose matches are about the payload (D9)
description: ...
rationale: ...
limitations: ...
false_positives: [...]
detection:
  condition: any         # any | all
  matchers:
    - field: decoded_target
      operator: startswith   # equals | contains | regex | startswith | endswith
      values: [/admin, /backup, /wp-login, /phpmyadmin, /.env]
      case_sensitive: false  # default false
aggregation:             # optional
  group_by: source_ip
  count: 5
  timeframe_seconds: 300
```

| ID | Title | Severity | Points | Source | Tactic / Technique | Stage | Logic |
|---|---|---|---|---|---|---|---|
| TL-001 | Sensitive endpoint reconnaissance | LOW | 5 | nginx | TA0043 / T1595 | reconnaissance | `decoded_target` starts with a sensitive prefix (decoding catches `/%61dmin`) |
| TL-002 | SSH brute force | HIGH | 15 | auth | TA0006 / T1110 | initial_access | ≥ 5 `auth_failure` from one IP within 300 s |
| TL-003 | SQL injection pattern | HIGH | 30 | nginx | TA0001 / T1190 | exploitation | regex on `decoded_target`: `UNION SELECT`, `OR 1=1`, `SLEEP(`, `BENCHMARK(`, `information_schema` |
| TL-004 | Offensive tool User-Agent | MEDIUM | 10 | nginx | `null` / `null` + note | `null` | `user_agent` contains `sqlmap`, `nikto`, `nmap`, `masscan`, `zgrab`, `gobuster`, `dirbuster` |

- **Two labels on TL-002.** `attack_stage: initial_access` is ThreatLens's kill-chain label. `mitre_tactic: TA0006` (Credential Access) is the ATT&CK tactic. Both are intentional and documented.
- **Files.**
  - One rule per `rules/*.yaml` file. Only the `.yaml` extension is read, in file-name order, and at least one file is required. Rules are sorted by ID.
  - **Rule snapshot.** `source_text` (the file exactly as loaded) and `source_sha256` are attached to every finding.
  - **Ruleset version.** `rs-` + the first 12 hex characters of SHA-256 over `<file name>\x1f<file sha256>\n` for each file. Any edit to any rule changes it.
- **Validator.** YAML goes through the strict safe loader (§D8). It checks:
  - Every key: unknown keys are errors; `aggregation` is optional.
  - `id` matches `TL-\d{3}`, IDs are unique across files, and `risk_points` is 1–100.
  - `mitre_tactic` matches `TA\d{4}` and `mitre_technique` matches `T\d{4}(\.\d{3})?`. A technique requires a tactic. `mitre_note` is required when either is `null`, and optional otherwise (TL-002 uses it to explain its two labels).
  - `attack_stage` is in `kill_chain_order` or `null`.
  - **Matcher fields** must exist for the rule's log source, so a typo or an always-null field cannot silently disable a rule:
    - nginx: `event_type`, `source_ip`, `target`, `method`, `path`, `query`, `decoded_target`, `status_code`, `user_agent`, `username`
    - auth: `event_type`, `source_ip`, `target`, `username`
  - Values are non-empty strings no longer than `limits.max_rule_pattern_length`.
  - `aggregation.group_by` must be `source_ip` in v1, because findings belong to one actor. `count` is at least 2.
- **Regex safety.** Python 3.11 `re` has no timeout. Each regex is parsed with CPython's own regex parser (`re._parser`) and its structure is walked. Two shapes are refused:
  - A repeat that can run more than once and contains an unbounded repeat (`(a+)+`, `(\s+select)+`, `(a|b+)*`).
  - Backreferences and conditional groups.

  Together with the line-length limit, this is the defence against catastrophic backtracking. No third-party regex library is added. The shipped TL-003 patterns were checked against adversarial 8 KB inputs: under 1 ms for all five.
- **Matching.** String operators are case-insensitive unless `case_sensitive: true` is set. A matcher on a `null` field never matches.

### 6.4 Findings, deduplication, risk and alerts

**Matching** (`detector.match_event`):

- A rule applies only to events of its `log_source`.
- The field value is read from the event. `null` never matches. Other values are compared as text: `status_code` 404 becomes `"404"`, and enums give their value.
- Comparison is case-insensitive (`casefold`) unless `case_sensitive: true`. `regex` uses `search`.
- A matcher matches on its first matching value. `any` needs at least one matcher to match; `all` needs every matcher.
- Each match is recorded as a readable condition string such as `user_agent contains 'nikto'`. A finding lists the distinct conditions of its evidence in `matched_conditions`.

**Finding granularity.** One finding per (`source_ip`, `rule_id`, `target`, deduplication window). Every matching event in that window is attached as evidence. The brief's example (20 recon requests) gives **1 finding with 20 `event_ids`** and 5 points.

- **Target in the key.** The brief's deduplication rule speaks of the same IP and rule. The target is added because campaign correlation (§6.5) needs exactly one target per finding. An IP running the same rule against two hosts in one window therefore gives two findings: broader activity, still bounded by the cap in §6.4. All v1 scenarios have a single target, so this does not change their expected results.
- **`finding_id`** = `fnd-` + the first 16 hex characters of SHA-256 over `rule_id`, `source_ip`, `target` and the first evidence `event_id`.
- **`detection_reason`** is a readable sentence: the number of events, the actor, the rule, the matched conditions and the window. For threshold rules it also gives the count and time span that crossed the threshold, and any duplicates attached but not counted.
- **`payload_signatures`** holds the distinct non-null signatures of the evidence events if the rule has `payload_evidence: true` (only TL-003), and is empty otherwise (D9). Correlation uses it.
- **`matched_event_ids`** (and `summary.matched_events`) are the events used as evidence in at least one finding. Events that matched a threshold rule but never reached the threshold are not counted as matched.
- The detector leaves `score_contribution`, `status` and `alert_reason` as `null`; the risk engine fills them in.

**Windows (non-aggregated rules).** Matching events for an (IP, rule) pair are sorted by (`timestamp`, `event_id`). The first event opens a window. Events with `t − t_open < dedup.window_seconds` (300) join it. The next event outside the window opens a new one.

**Aggregated rules (TL-002).**

- Qualifying non-duplicate events per `group_by` value (and target) are scanned in order with a sliding `timeframe_seconds` window. The window is inclusive: five failures spanning exactly 300 s trigger; spanning 301 s they do not. Duplicates inside the sliding window are kept as evidence but not counted.
- When the count reaches `count`, a finding opens. Its detection `timestamp` is the event that crossed the threshold, and its evidence is the events in the sliding window.
- Further qualifying events within 300 s of the finding's opening join it as evidence.
- After that window closes, the counter restarts from events after the close.

**Finding times.** `timestamp` is the detection time (first matching event, or the threshold-crossing event). `first_seen` and `last_seen` span all attached events.

**Risk score.** For each actor: the sum over findings of `score_contribution`. A finding's `score_contribution` is its rule's `risk_points` if it is among the first `max_windows_per_rule` (3) findings of that (IP, rule) pair in chronological order, and 0 otherwise. Different rules always add separately. Maximum contributions per rule: TL-001 15, TL-004 30, TL-002 45, TL-003 90.

**Risk level.** Configurable thresholds: LOW ≥ 0, MEDIUM ≥ 20, HIGH ≥ 40, CRITICAL ≥ 60. The score is a relative prioritisation number, never a probability of compromise.

**Finding status.** `ALERT` or `OBSERVED`, with `alert_reason`:

- `severity`: the rule's severity is in `risk.alert_severities` (HIGH, CRITICAL). This applies regardless of the actor's score.
- `actor_risk`: the actor's score is ≥ `risk.alert_escalation_score` (60), which escalates all of that actor's findings.

When both apply, `alert_reason` is `severity`, because that finding would be an alert on its own.

**Actor status.** `ALERT` if any of its findings is an alert, otherwise `OBSERVED`. Actors with no findings are `OBSERVED` with score 0.

**Actor record.** One actor per source IP seen in the events.

- **Fields:**
  - the brief's fields (`source_ip`, `risk_score`, `risk_level`, `status`, `finding_ids`, `event_ids`, `campaign_ids`, `timeline`);
  - `first_seen` and `last_seen`, across its events and findings;
  - `targets` (sorted);
  - `score_breakdown`: one item per rule with its points, counted findings, findings left out by the cap, and subtotal, so the score can be explained line by line.
- **Order.** Actors are sorted by risk score (descending), then by IP numerically (IPv4 before IPv6), so `192.0.2.9` comes before `192.0.2.10`.
- **Timeline.** The actor's events and findings, sorted by (`timestamp`, event before finding, ID), so a finding never appears before the event that triggered it.
- **Timeline summaries.** Built from parsed fields, never from raw text:
  - events: `GET /path?query -> 404` or `auth_failure for user root`;
  - findings: `TL-001 <title> (LOW, OBSERVED)`.

  They are still untrusted text for display purposes.
- `campaign_ids` is filled in by the correlation engine.

**Worked example.** IP A sends 20 recon requests within 4 minutes (TL-001), then 30 minutes later 8 more (TL-001, new window), using `nikto` throughout (TL-004).

- Findings: 2 × TL-001 (5 + 5) and 2 × TL-004 (10 + 10).
- Score 30, MEDIUM. No HIGH-severity rule fired, so all findings are `OBSERVED` and the actor is `OBSERVED`.

### 6.5 Campaign correlation

- **Scope.** Correlation runs **per target**. Nodes are actors with at least one finding on that target. A campaign therefore has one `target`, and an actor may belong to several campaigns (`campaign_ids`).
- **Pair evidence.** For two findings *fa* (actor A) and *fb* (actor B ≠ A) on the same target:
  - **Gate:** the time gap between their evidence intervals (`[first_seen, last_seen]`; 0 if they overlap) must be ≤ `correlation.window_seconds` (600). Only events attached to the findings are used, never the actor's other activity.
  - Passing the gate earns **same target 20** + **temporal proximity 15**.
  - **Kill-chain handoff 35:** both findings have a non-null `attack_stage`, the earlier-starting finding has a strictly earlier stage in `kill_chain_order` (reconnaissance → initial_access → exploitation), and it starts no later than the other. The direction (A → B) is recorded.
  - **Shared payload signature 40:** both findings carry (via `payload_evidence` rules, D9) at least one identical payload signature.
  - The pair score is the sum, capped at 100.
- **Edge.** Edge(A, B) = the highest pair score over their finding pairs. Ties are broken by the higher uncapped sum, then by (`finding_id` of A, `finding_id` of B). Target and time alone reach at most 35, below the threshold of 60, as required.
  - **Fields:**
    - `ip_a` and `ip_b` (numeric order), `target`, and the two finding IDs;
    - `score` (capped) and `raw_score` (the plain sum, for example 110);
    - `confidence_level`, from the same table as campaigns;
    - `detected_at`, when both findings existed;
    - the evidence items, each with its weight and a readable description. The handoff description states its direction, and the payload description quotes the full signature.
  - **All gated edges are output**, including WEAK and POSSIBLE ones below the threshold, so an analyst can see why actors were *not* grouped (for example the botnet scenario's 35-point edges).
- **Grouping.** Keep edges with score ≥ `correlation.campaign_threshold` (60). Each connected component with ≥ 2 actors is a campaign.
- **Confidence.** The weakest edge needed to keep all members connected, i.e. the minimum edge on the component's maximum spanning tree. It is not a sum of edges. Levels are configurable: WEAK ≥ 0, POSSIBLE ≥ 30, STRONG ≥ 60, HIGH ≥ 80. Confidence describes the correlation evidence, never the probability that the actors are the same.
- **`formed_at`.** The latest detection time among the spanning-tree edges' finding pairs. Replay shows the campaign only from then on (brief §15.6).
- **`campaign_id`.** `cmp-` + the first 12 hex characters of SHA-256 over the target and the sorted member IPs.
- **Campaign fields.**
  - `actor_ips` (numeric order);
  - `finding_ids`: the findings used by the campaign's edges, in chronological order;
  - `confidence_score` and `confidence_level`;
  - `confidence_reason`: names the weakest necessary link and its evidence types, and states that confidence is not a probability;
  - `edges` (all strong edges among the members) and `spanning_edges` (the tree that sets the confidence);
  - `first_seen` and `last_seen` over those findings, and `formed_at`.
- **Spanning tree.** Kruskal over strong edges sorted by (−score, `ip_a`, `ip_b`), so equal-score ties are deterministic.
- **Order.** Campaigns are sorted by (`formed_at`, `campaign_id`). Actors receive their sorted `campaign_ids`.
- Level lookup for both risk and confidence tables is one function, `config.classify_level`.
- **Cost.** Pairs are compared per target: O(actors² × findings per actor²). This is fine for the scenario sizes. Large inputs are a Phase 4 performance item.

**Worked example** (Scenario 3, §6.10: A recon then SQLi probe, B SSH brute force, C SQLi with the same probe):

| Edge | Best finding pair | Evidence | Score |
|---|---|---|---|
| A ↔ B | A TL-001 (recon) → B TL-002 | target + time + handoff | 70 |
| A ↔ C | A TL-003 ↔ C TL-003 (same probe) | target + time + shared payload (same stage, so no handoff) | 75 |
| B ↔ C | B TL-002 → C TL-003 | target + time + handoff | 70 |

The maximum spanning tree is {C–A 75, C–B 70}, so confidence = **70, STRONG**.

Before D9, A's recon finding also carried the probe's signature, which gave A–C 110 → 100. The confidence was 70 either way, because the weakest necessary link decides it.

### 6.6 Configuration (`config/threatlens.yaml`)

```yaml
limits:
  max_file_size_bytes: 52428800
  max_line_length: 8192
  max_rule_pattern_length: 512
dedup:
  window_seconds: 300
  max_windows_per_rule: 3
risk:
  levels: {LOW: 0, MEDIUM: 20, HIGH: 40, CRITICAL: 60}
  alert_escalation_score: 60
  alert_severities: [HIGH, CRITICAL]
correlation:
  window_seconds: 600
  campaign_threshold: 60
  weights: {same_target: 20, temporal_proximity: 15, kill_chain_handoff: 35, shared_payload_signature: 40}
  confidence_levels: {WEAK: 0, POSSIBLE: 30, STRONG: 60, HIGH: 80}
  kill_chain_order: [reconnaissance, initial_access, exploitation]
```

Each scenario has its own `scenario.yaml`:

```yaml
scenario_id: scenario_1_botnet_noise
title: Botnet noise
year: 2026
timezone: Asia/Jakarta
sources:
  - {file: access.log, log_source: nginx, target: web-server-01}
  - {file: auth.log,   log_source: auth,  target: web-server-01}
```

- **Validation of `scenario.yaml`** (errors are prefixed with the file's path):
  - Required keys are `scenario_id`, `title`, `year`, `timezone` and `sources`; `description` is optional. Unknown keys are errors.
  - `scenario_id` matches `[a-z0-9][a-z0-9_]{0,63}` and must equal the folder name, so the output folder and the input folder can never disagree.
  - `year` is an integer (not a boolean) in 1970–9999.
  - `timezone` must load with `zoneinfo.ZoneInfo`. Path-like values (`../../etc/passwd`, absolute paths) and unknown names are refused.
  - `sources` is a non-empty list of `{file, log_source, target}`. `target` is a host name (`[A-Za-z0-9][A-Za-z0-9.-]{0,252}`).
- **Path validation.**
  - `file` must be a plain file name inside the scenario folder: `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, no `..`, no separators, not absolute.
  - Windows device names (`NUL`, `CON`, `COM1`, … with or without an extension) are refused.
  - A file may be listed only once, compared case-insensitively because Windows file names are.
  - At parse time, a log file that is a symbolic link, or that resolves outside the scenario folder, is refused with `LogFileError` (added in the Phase 1 review).
  - Output is written only under `data/output/<scenario_id>/`.

### 6.7 Output

- **Top-level keys.**
  - Required by brief §11: `metadata`, `summary`, `actors`, `campaigns`, `findings`, `alerts`, `timeline`, `parse_errors`.
  - Added:
    - `skipped_lines` (D7);
    - `events`: all normalized events, so the dashboard can show any event and replay benign traffic too;
    - `correlation_edges`: every gated actor-pair edge, including the ones below the threshold.
- **`metadata`.**
  - `project`, `schema_version` (`"1.0"`), `engine_version`, `ruleset_version`, `generated_at` (UTC, whole seconds);
  - `scenario` (`scenario_id`, `title`, `description`);
  - `timestamp_timezone` (`"UTC"`);
  - `configuration`: the thresholds used, as plain mappings such as `{"LOW": 0, ...}`;
  - `rules`: ID, title, severity, points, file and SHA-256 for each rule.
- **`summary`.** The brief's seven totals, plus `total_skipped_lines` and `total_correlation_edges`.
- **`alerts`.** Short references to the ALERT findings: `finding_id`, `rule_id`, `title`, `severity`, `source_ip`, `target`, `timestamp`, `alert_reason`. The full data stays in `findings`.
- **`timeline`.** All actor timelines merged, in the same order rule as actor timelines.
- **Formats.** Datetimes are written as `YYYY-MM-DDTHH:MM:SSZ`, enums as their values, tuples as lists. Raw text stays raw; JSON escapes control characters, and HTML escaping is the dashboard's job.
- **Atomic write.**
  1. Write to a temporary file in the target folder (UTF-8, LF line endings).
  2. `fsync` it.
  3. `os.replace` it into place.

  On any failure the temporary file is removed and nothing is left behind.
- **Contained.** The output path `<output root>/<scenario_id>/analysis_output.json` is checked to stay inside the output root.
- **Determinism:**
  - JSON is written with sorted keys and a trailing newline.
  - Actors are sorted by risk score descending, then by IP numerically.
  - Findings and the timeline are sorted by (`timestamp`, `event_id` / `finding_id`).
  - Two runs are identical apart from `generated_at`. Tests check this, and a manual run on Scenario 1 (379,939 bytes, 0 CR bytes) differed in that one line only.
- **Generated output is not committed** (`data/output/*/` is git-ignored). How the dashboard receives it is decided in Phase 4.

**CLI.**

```
threatlens analyze --scenario DIR [--config FILE] [--rules DIR] [--output DIR]
```

- The command runs the whole pipeline and prints totals and the output path.
- Expected input problems (missing files, invalid YAML or rules, unreadable logs, unwritable output) print one `error:` line and exit with code 1. Usage errors exit with 2.
- Unexpected exceptions are bugs and surface with a traceback.
- `python -m engine.cli analyze ...` works too.

### 6.8 Scenario 1 — Botnet noise

`scripts/generate_scenarios.py` uses seed 1337 and fixed timestamps (2026-12-01 09:00–09:30, Asia/Jakarta, target `web-server-01`). It writes `data/scenarios/scenario_1_botnet_noise/`, and the files are reproduced byte for byte (tested).

| Actor | Activity | Expected |
|---|---|---|
| 198.51.100.20–29 | Ten visitors browsing, including searches for `union jack shirt` and `how to sleep better`, and `/blog/benchmarking-databases` | No findings: these are the TL-003 false-positive checks |
| 192.0.2.50 | Administrator using `/admin` (four requests in four minutes) and a publickey SSH login | One TL-001 finding, LOW, OBSERVED: a documented false positive that does not alert |
| 203.0.113.10 | zgrab scan, under 5 minutes | TL-001 + TL-004 = 15, LOW |
| 203.0.113.11 | masscan scan | TL-001 + TL-004 = 15, LOW |
| 203.0.113.12 | Nmap Scripting Engine scan, plus 3 SSH root failures | TL-001 + TL-004 = 15, LOW; the 3 failures are below the TL-002 threshold |
| 203.0.113.13 | python-requests scan and one TLS handshake line | TL-001 = 5, LOW; the TLS line is an `invalid_request_line` parse error |
| 198.51.100.21 | Two SSH password typos, then a successful login | No findings |

**Result:**

- 216 events, 1 parse error, 5 skipped lines (CRON, systemd, sshd `Connection closed`);
- 8 findings, all LOW or MEDIUM, and **0 alerts**;
- 15 actors, with the highest score 15;
- 7 correlation edges, all 35 (POSSIBLE): same target and time only, with no handoff, because bots only do reconnaissance or carry a stage-less User-Agent. This gives **0 campaigns**.

### 6.9 Scenario 2 — Low and slow

Seed 2026; 2026-12-02 01:00–02:00 Asia/Jakarta; target `web-server-01`. This implements D4. The attackers' times are exact (no jitter), so every expected value below was derived by hand before the generator was written. The engine matched it on the first run.

| Actor | Activity | Expected |
|---|---|---|
| 203.0.113.50 (steady guesser) | Nikto recon 01:05:00–01:05:40 (`/.env`, `/wp-login.php`, `/phpmyadmin/`). SSH burst 1: a failure every 50 s from 01:10:00, 8 users. Burst 2: from 01:30:00, 6 users. Non-root guesses also log `Invalid user`. | TL-001 (3 events, +5) and TL-004 (3, +10), both OBSERVED. TL-002 at 01:13:20 (the 5th failure, with 3 later failures joining, 8 events, +15) and TL-002 at 01:33:20 (6 events, +15), both ALERT (`severity`). **45, HIGH, ALERT.** |
| 198.51.100.77 (low and slow) | 15 failures, one every 240 s from 01:00:30 to 01:56:30, users `root, admin, test` | **No finding, 0, OBSERVED.** No 300 s window holds more than 2 failures: the documented TL-002 blind spot. |
| 198.51.100.40, 192.0.2.60 | One typo then a login; a publickey login | No findings |
| 198.51.100.30–34 | Night-time browsing | No findings |

**Result:**

- 98 events, 0 parse errors, 5 skipped lines;
- 4 findings and 2 alerts;
- 9 actors and 0 campaigns (only one actor has findings).

The score breakdown shows how the attacker escalated: TL-001 5, TL-004 10, TL-002 30.

### 6.10 Scenario 3 — Coordinated attack

Seed 3; 2026-12-03 14:00–14:30 Asia/Jakarta; target `web-server-01`. The attack times are exact, the expected values were derived by hand (Phase 2 plan, session P2-2), and the engine matched them on the first run.

| Actor | Activity | Findings | Score |
|---|---|---|---|
| A 203.0.113.70 | Nikto on 5 sensitive paths, then the probe `' OR '1'='1` | TL-001 (5), TL-004 (6), TL-003 (1, payload X) | 45 HIGH, ALERT |
| B 198.51.100.90 | SSH brute force every 15 s (8 attempts), then `Accepted password for webadmin` | TL-002 (8) | 15 LOW, ALERT |
| C 192.0.2.80 | sqlmap: baseline, the **same** probe, UNION SELECT, SLEEP(5) | TL-004 (4), TL-003 (3) | 40 HIGH, ALERT |
| S 192.0.2.99 | Unrelated zgrab scan a few minutes later | TL-004 (4), TL-001 (2) | 15 LOW, OBSERVED |

**Result:**

- 85 events and 8 findings, 3 of them alerts;
- **1 campaign** {192.0.2.80, 198.51.100.90, 203.0.113.70}, confidence **70, STRONG**, formed at 07:08:20Z, when C's TL-003 fired;
- S has three 35-point POSSIBLE edges and stays out of the campaign: it started after the others, so there is no handoff, and it has no payload evidence;
- B's successful login is visible on its timeline but raises no finding. Success after failures has no rule in v1 (limitation, §7).

**Expected-output files.** Starting in Phase 2, each scenario's expected results are written by hand in `tests/fixtures/expected/<scenario_id>.yaml`: findings, the actors that matter for the story, and campaigns. `tests/integration/test_expected_outputs.py` checks that the generator reproduces the committed data and that the engine's results equal the file.

## 7. Known limitations (to appear in README)

- **Low-and-slow blind spot.** Activity below 5 failures per 300 s is not detected by TL-002 (Scenario 2 demonstrates it).
- **Coincidental handoff.** In noisy internet-facing environments, unrelated actors (for example independent bots, one scanning and one probing SQLi on the same host within 10 minutes) can reach target + time + handoff = 70 and be grouped as a campaign. Scenario 1 avoids this by design. The weights are the brief's (§4B); revisiting them needs the owner's approval.
- **IP-based actors.** Shared or NATed IPs merge different people; rotating IPs split one attacker.
- **Strict parsing drops some evidence.** Malformed request lines, often sent by scanners, are parse errors in v1.
- **Pattern-based detection.** Obfuscated SQL injection and slow brute force can evade the four rules.
- **Payload evidence only from TL-003 (D9).** Identical tooling in reconnaissance (for example the same scanner probe sent by two bots) does not count as shared payload evidence. This is intentional: it trades some recall for avoiding the trivial-query false positive found in the Phase 1 review.
- **Success after failures is not detected.** A brute force followed by `Accepted password` (Scenario 3, actor B) is visible on the timeline, but no v1 rule raises a finding for the successful login (T1078).
- **Output size.** Every event appears in `events`, in its actor's timeline and in the global timeline, so the JSON grows by about 1.5 KB per log line. The Phase 1 review measured 110,000 lines → 166 MB. That is fine for the scenarios (under 1 MB), but a Phase 4 performance item before larger inputs.
- **Synthetic data only**, generated for this project.

## 8. Phase 1 plan (sessions of 1–3 hours)

| Session | Scope | Verification |
|---|---|---|
| 1 | git init, `pyproject.toml`, venv, folder skeleton, `engine/models.py`, `engine/config.py` + `config/threatlens.yaml` | Install succeeds; tests for models and config pass |
| 2 | Nginx parser | Valid and invalid sample lines give the expected events and parse errors |
| 3 | auth.log parser + `scenario.yaml` loading | Same, including year rollover and hostname check |
| 4 | Four rule files, `rule_loader.py` + validator | Four rules load; malformed YAML and unsafe regex are rejected with clear messages |
| 5 | `detector.py`: matching, aggregation, findings + evidence, deduplication | Finding counts and `event_ids` match hand counts |
| 6 | `risk_engine.py` + actor aggregation | Brief example (20 recon → 5) and the worked example in §6.4 |
| 7 | `correlation_engine.py` | Three correlated actors vs unrelated actors vs out-of-window events |
| 8 | `exporter.py`, `cli.py`, Scenario 1 data via `scripts/generate_scenarios.py` | Two runs give identical JSON apart from `generated_at` |
| 9 | Phase 1 review (correctness, security, edge cases, false positives, evidence integrity) and fixes | Brief §19 Phase 1 acceptance criteria |

- Each session ends with small tests that prove its code runs. The full suite (negative, regression, three scenarios) is Phase 2, as in the brief.
- Each session ends with a commit. Nothing is pushed until the owner asks.

## 9. Left to later phases

- **Phase 2:** exact contents of Scenarios 2 and 3 and their expected-output fixtures.
- **Phase 3:** dashboard layout and visual design, scenario index file, whether a relationship graph helps, replay clock implementation, how JSON is copied into `dashboard/public/`.
- **Phase 4:** CI workflow details, GitHub Pages deployment, screenshots.

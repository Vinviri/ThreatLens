# Detection Rules

ThreatLens v1 ships four YAML rules in [`rules/`](../rules). This page summarises them. The YAML files are the source of truth: each one carries its own description, rationale, limitations and false positives next to the detection logic, so the two cannot drift apart (design D6).

| ID | Title | Severity | Risk points | Log source | ATT&CK tactic / technique | Kill-chain stage |
|---|---|---|---|---|---|---|
| [TL-001](#tl-001-sensitive-endpoint-reconnaissance) | Sensitive endpoint reconnaissance | LOW | 5 | nginx | TA0043 Reconnaissance / T1595 Active Scanning | reconnaissance |
| [TL-002](#tl-002-ssh-brute-force) | SSH brute force | HIGH | 15 | auth | TA0006 Credential Access / T1110 Brute Force | initial_access |
| [TL-003](#tl-003-sql-injection-pattern-in-request) | SQL injection pattern in request | HIGH | 30 | nginx | TA0001 Initial Access / T1190 Exploit Public-Facing Application | exploitation |
| [TL-004](#tl-004-offensive-tool-user-agent) | Offensive tool User-Agent | MEDIUM | 10 | nginx | none, on purpose (see the rule) | none |

## How rules are evaluated

- **Matching.**
  - A rule applies only to events from its `log_source`.
  - String comparisons are case-insensitive unless the rule sets `case_sensitive: true`. `regex` uses search, not a full match.
  - A matcher on a `null` field never matches.
- **Deduplication.**
  - Matches for one (source IP, rule, target) are grouped into 300-second windows.
  - Each window is **one finding**, with every matching event attached as evidence. Twenty reconnaissance requests in one window give one finding worth 5 points, not 100.
- **Aggregation.** TL-002 counts at least 5 qualifying events within an inclusive 300 s sliding window. Duplicate log lines are kept as evidence but never counted, so a line delivered twice cannot create a brute force.
- **Risk cap.** One (IP, rule) pair adds its points for at most 3 windows (`max_windows_per_rule`). Maximum contributions are: TL-001 15, TL-004 30, TL-002 45, TL-003 90.
- **Alert or observed.**
  - HIGH and CRITICAL findings are always **ALERT** (`alert_reason: severity`).
  - When an actor's total score reaches 60, all of its findings become ALERT (`alert_reason: actor_risk`).
  - Everything else is **OBSERVED**: analysed and shown, but not raised.
- **Traceability.** Every finding carries the exact YAML text of its rule (`matched_rule_yaml`) and the rule's SHA-256. The ruleset version (`rs-…`) is a hash over all rule files, so any edit to a rule shows up in the output.
- **Safety at load time.**
  - Rules go through a strict YAML loader: `safe_load` semantics, duplicate keys rejected, unknown keys rejected.
  - Matcher fields must exist for the log source.
  - Regexes are parsed with CPython's own parser and rejected if they contain nested unbounded repeats or backreferences, the shapes that cause catastrophic backtracking.

## TL-001 Sensitive endpoint reconnaissance

- **Logic:** `decoded_target` (path and query, percent-decoded up to twice) **starts with** one of `/admin`, `/backup`, `/wp-login`, `/phpmyadmin`, `/.env`. Decoding catches `/%61dmin`.
- **Why:** scanners and attackers probe well-known sensitive paths before choosing how to attack. The response code does not matter; the request itself shows intent.
- **Severity LOW, 5 points:** one request is weak evidence.
- **Limitations:**
  - Prefixes only.
  - Paths outside the list are not covered, and neither are evasions such as `//admin` or `/./admin`.
- **False positives:**
  - Administrators on a site that really has `/admin`.
  - Paths sharing a prefix (`/administrator-guide`).
  - The owner's own monitoring.
  - Scenario 1 shows an administrator staying OBSERVED.

## TL-002 SSH brute force

- **Logic:** at least 5 `auth_failure` events (sshd `Failed password`) from one source IP within 300 s.
- **Why:** a person rarely mistypes a password five times in five minutes. Bursts like this are the signature of Hydra-style guessing and credential stuffing.
- **Two labels, both intentional:**
  - The ATT&CK tactic is Credential Access (TA0006).
  - The kill-chain stage is `initial_access`, because ThreatLens places password guessing at the step where an attacker tries to get onto the host.
- **Limitations:**
  - **Low and slow.** Guessing slower than 5 per 300 s is not detected. Scenario 2 demonstrates this blind spot on purpose.
  - Guessing spread across many IPs is missed.
  - Public-key failures are not counted.
  - `Invalid user` lines are a separate event type, so one attempt is never counted twice.
- **False positives:**
  - A script retrying with a wrong saved password.
  - Many users behind one NAT address.
  - Authorised password audits.

## TL-003 SQL injection pattern in request

- **Logic:** regex search on `decoded_target`:

  | Pattern | Catches |
  |---|---|
  | `\bunion\s+(?:all\s+)?select\b` | UNION SELECT data extraction |
  | `\bor\s+['"]?1['"]?\s*=\s*['"]?1\b` | `OR 1=1`, `OR '1'='1'` tautology |
  | `\b(?:pg_)?sleep\s*\(\s*\d` | `SLEEP(5)`, `pg_sleep(5)` time delay |
  | `\bbenchmark\s*\(\s*\d` | `BENCHMARK(n, …)` time delay |
  | `\binformation_schema\b` | schema enumeration |

- **Why:** these are the building blocks of most SQL injection attempts and of tools such as sqlmap, and they rarely appear in legitimate URLs.
- **Payload evidence.** This is the only rule with `payload_evidence: true` (design D9). Two actors whose TL-003 findings share an identical decoded query earn the 40-point "identical payload" correlation evidence. Reconnaissance hits never do, so shared trivial queries such as `?lang=en` cannot link unrelated scanners.
- **Limitations:**
  - URL only: no request bodies, headers or cookies. A POST body injection is invisible in an access log.
  - Comment-split keywords (`UNION/**/SELECT`), `CHAR()` encoding and other tautologies (`OR 2=2`) evade it.
  - A match is an attempt, not proof of successful exploitation.
- **False positives:**
  - Search boxes where users type SQL, such as a database tutorial. Scenario 1 checks that searches like "union jack shirt" and "how to sleep better" do not fire.
  - The owner's own scanners.

## TL-004 Offensive tool User-Agent

- **Logic:** `user_agent` **contains** `sqlmap`, `nikto`, `nmap`, `masscan`, `zgrab`, `gobuster` or `dirbuster`.
- **Why:** many offensive tools announce themselves in their default User-Agent.
- **No ATT&CK technique (design D5).**
  - A User-Agent identifies tooling, not a technique. Most of the listed tools are scanners, but sqlmap is exploitation tooling.
  - The technique comes from findings on the same requests, such as TL-001 or TL-003.
  - `attack_stage` is null too, so a User-Agent alone can never create a kill-chain handoff between two actors.
- **Limitations:**
  - The client chooses its User-Agent, so the absence of a match proves nothing.
  - Only the seven listed names are checked.
- **False positives:**
  - Authorised scans.
  - The owner's own nmap or masscan inventory.
  - Unrelated agents containing one of the names.

## Adding a rule

1. Add `rules/<name>.yaml` with every field shown above. The validator rejects unknown or missing keys, bad ATT&CK IDs, unsafe regexes and fields that do not exist for the log source.
2. Add attack and benign cases to `tests/unit/test_rule_loader.py` or `tests/unit/test_negative_cases.py`.
3. Run `pytest`. Expected-output tests fail if a scenario's results change, which is the point: update `tests/fixtures/expected/` only when the change is intended.

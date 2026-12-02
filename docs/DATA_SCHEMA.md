# Data Schema

The engine writes one `analysis_output.json` per scenario (schema version `1.0`):

- the CLI writes it to `data/output/<scenario_id>/analysis_output.json`;
- `scripts/export_dashboard_data.py` writes it to `dashboard/public/data/<scenario_id>.json`, next to an `index.json`.

The dashboard's TypeScript types in [`dashboard/src/utils/analysisTypes.ts`](../dashboard/src/utils/analysisTypes.ts) mirror this schema field for field, and its loader validates the shape before use.

**Conventions:**

- **Timestamps** are UTC ISO-8601 with whole seconds: `2026-12-03T07:08:20Z`.
- **Enums** are written as their values: `HIGH`, `ALERT`, `nginx`.
- **`null`** means absent, never an empty string. The one exception is `query: ""`, which means a bare `?`.
- **Determinism.** Keys are sorted and the file ends with a newline. Two runs on the same input are identical except for `metadata.generated_at`.
- **Untrusted text.** `raw_log`, `decoded_target`, `user_agent`, `username`, summaries, reasons and rule YAML are kept exactly as found. Anyone displaying them must treat them as untrusted text.

## Top level

| Key | Type | Content |
|---|---|---|
| `metadata` | object | Run and configuration details (below) |
| `summary` | object | Totals |
| `actors` | Actor[] | One per source IP, by risk score descending, then IP numerically |
| `campaigns` | Campaign[] | By `formed_at`, then `campaign_id` |
| `findings` | Finding[] | By `timestamp`, then `finding_id` |
| `alerts` | AlertRef[] | Short references to the ALERT findings |
| `timeline` | TimelineEntry[] | Every actor's timeline merged |
| `parse_errors` | ParseError[] | Lines rejected by the strict parsers |
| `skipped_lines` | SkippedLine[] | Valid but out-of-scope lines (design D7) |
| `events` | NormalizedEvent[] | Every parsed line, so the dashboard can show and replay benign traffic too |
| `correlation_edges` | CorrelationEdge[] | Every gated actor pair, including those below the campaign threshold |

The brief's §11 requires the first eight keys. The last three are additions recorded in design §6.7.

## `metadata`

| Field | Example |
|---|---|
| `project` | `"ThreatLens"` |
| `schema_version` | `"1.0"` |
| `engine_version` | `"1.0.0"` |
| `ruleset_version` | `"rs-ff069d434810"`: a hash over every rule file |
| `generated_at` | `"2026-12-01T00:00:00Z"` |
| `scenario` | `{scenario_id, title, description}` |
| `timestamp_timezone` | `"UTC"` |
| `configuration` | The thresholds used: `dedup`, `risk` (levels, escalation score, alert severities), `correlation` (window, threshold, weights, confidence levels, kill-chain order) |
| `rules` | Per rule: `rule_id`, `title`, `severity`, `risk_points`, `source_file`, `source_sha256` |

## `summary`

`total_events`, `matched_events` (events used as evidence by at least one finding), `total_findings`, `total_alerts`, `total_actors`, `total_campaigns`, `total_parse_errors`, `total_skipped_lines` and `total_correlation_edges`, all integers.

## Normalized event

| Field | Type | Notes |
|---|---|---|
| `event_id` | string | `evt-` + 16 hex characters of SHA-256(scenario, file, line, raw line) |
| `timestamp` | timestamp | Converted to UTC |
| `source_ip` | string | Canonical form |
| `target` | string | From `scenario.yaml` |
| `log_source` | `nginx` \| `auth` | |
| `event_type` | `http_request` \| `auth_failure` \| `auth_success` \| `auth_invalid_user` | |
| `raw_log` | string | The original line, unmodified |
| `raw_sha256` | string | SHA-256 of the original line bytes |
| `source_file`, `line_number` | string, integer | Where the line came from |
| `method`, `path`, `query`, `status_code`, `user_agent` | string \| integer \| null | HTTP only |
| `decoded_target` | string \| null | Path and query, percent-decoded up to twice. Content rules read this field. |
| `username` | string \| null | sshd user, or the Nginx remote user |
| `payload_signature` | string \| null | SHA-256 of the lowercased decoded query |
| `duplicate_of` | string \| null | `event_id` of an identical earlier line in the same file |

## Finding

| Field | Type | Notes |
|---|---|---|
| `finding_id` | string | `fnd-` + 16 hex characters of SHA-256(rule, IP, target, first evidence event) |
| `rule_id`, `title`, `severity`, `risk_points` | | From the rule |
| `source_ip`, `target`, `log_source` | | One actor, one target per finding |
| `mitre_tactic`, `mitre_technique`, `mitre_note` | string \| null | `null` with a note for TL-004 |
| `attack_stage` | string \| null | Kill-chain stage used by correlation |
| `timestamp` | timestamp | Detection time: the first match, or the event that crossed the threshold |
| `first_seen`, `last_seen` | timestamp | Span of the attached evidence |
| `event_ids` | string[] | All evidence events |
| `evidence` | EvidenceItem[] | `event_id`, `timestamp`, `source_file`, `line_number`, `raw_log`, `raw_sha256`, `duplicate_of` |
| `payload_signatures` | string[] | Only for rules with `payload_evidence: true` (TL-003) |
| `matched_conditions` | string[] | For example `decoded_target regex '\bunion\s+(?:all\s+)?select\b'` |
| `detection_reason` | string | A readable sentence: events, actor, rule, conditions and window |
| `matched_rule_yaml`, `rule_sha256` | string | The exact rule file used, and its hash |
| `score_contribution` | integer | `risk_points`, or 0 beyond the 3-window cap |
| `status` | `ALERT` \| `OBSERVED` | |
| `alert_reason` | `severity` \| `actor_risk` \| null | |

`alerts[]` repeats `finding_id`, `rule_id`, `title`, `severity`, `source_ip`, `target`, `timestamp` and `alert_reason` for each ALERT finding.

## Actor

| Field | Type | Notes |
|---|---|---|
| `source_ip` | string | The actor's identity in v1 |
| `risk_score`, `risk_level`, `status` | | Capped sum, level from the configured thresholds, ALERT if any finding is an alert |
| `finding_ids`, `event_ids`, `campaign_ids` | string[] | |
| `first_seen`, `last_seen`, `targets` | | |
| `score_breakdown` | ScoreItem[] | Per rule: `risk_points`, `counted_findings`, `capped_findings`, `subtotal` |
| `timeline` | TimelineEntry[] | Events and findings in order. An event always comes before the finding it triggered. |

**TimelineEntry:** `timestamp`, `entry_type` (`event` or `finding`), `ref_id`, `source_ip`, `target`, and a `summary` such as `GET /admin -> 404` or `TL-001 Sensitive endpoint reconnaissance (LOW, OBSERVED)`. Entries are short references; the full record lives in `events` or `findings`.

## Correlation edge

| Field | Type | Notes |
|---|---|---|
| `ip_a`, `ip_b` | string | In numeric order |
| `target` | string | |
| `finding_id_a`, `finding_id_b` | string | The finding pair that gave the best score |
| `score`, `raw_score` | integer | Capped at 100; the raw sum |
| `confidence_level` | `WEAK` \| `POSSIBLE` \| `STRONG` \| `HIGH` | |
| `evidence` | object[] | `evidence_type` (`same_target`, `temporal_proximity`, `kill_chain_handoff`, `shared_payload_signature`), `weight`, `description` |
| `detected_at` | timestamp | When both findings existed |

## Campaign

| Field | Type | Notes |
|---|---|---|
| `campaign_id` | string | `cmp-` + 12 hex characters of SHA-256(target, sorted member IPs) |
| `target`, `actor_ips` | | |
| `finding_ids` | string[] | The findings behind the campaign's edges, in time order |
| `confidence_score`, `confidence_level` | | The minimum edge on the maximum spanning tree |
| `confidence_reason` | string | Names the weakest necessary link, and states that confidence is not a probability |
| `edges`, `spanning_edges` | CorrelationEdge[] | All strong edges among members; the tree that sets the confidence |
| `first_seen`, `last_seen`, `formed_at` | timestamp | `formed_at` is when the evidence was complete. The replay shows the campaign from then on. |

## Parse errors and skipped lines

- **ParseError:** `source_file`, `line_number`, `reason`, `raw_log` (escaped or truncated when needed), `detail`.
  - Reasons include `invalid_format`, `invalid_ip`, `invalid_timestamp`, `invalid_request_line`, `invalid_status`, `invalid_auth_message`, `hostname_mismatch`, `line_too_long`, `invalid_utf8`, `control_characters` and `byte_order_mark`.
  - Every reason and its test are listed in [PARSER_EDGE_CASES.md](PARSER_EDGE_CASES.md).
- **SkippedLine:** `source_file`, `line_number`, `reason` (`empty_line` or `unsupported_message`).

## Dashboard index

`dashboard/public/data/index.json` has the fields `schema_version`, `generated_at` and `scenarios[]`. Each scenario entry has `scenario_id`, `title`, `description`, `file` (the scenario's JSON file name) and `summary` (the same totals as above).

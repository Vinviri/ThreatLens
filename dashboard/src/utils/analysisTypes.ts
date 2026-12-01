// Types for the engine's analysis_output.json (design §6.7) and the dashboard index
// written by scripts/export_dashboard_data.py. Field names match the JSON exactly.

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type RiskLevel = Severity;
export type Status = "ALERT" | "OBSERVED";
export type ConfidenceLevel = "WEAK" | "POSSIBLE" | "STRONG" | "HIGH";
export type LogSource = "nginx" | "auth";
export type EventType = "http_request" | "auth_failure" | "auth_success" | "auth_invalid_user";
export type AlertReason = "severity" | "actor_risk";
export type CorrelationEvidenceType =
  | "same_target"
  | "temporal_proximity"
  | "kill_chain_handoff"
  | "shared_payload_signature";

/** ISO-8601 UTC timestamp such as "2026-12-03T07:08:20Z". */
export type Timestamp = string;

export interface NormalizedEvent {
  event_id: string;
  timestamp: Timestamp;
  source_ip: string;
  target: string;
  log_source: LogSource;
  event_type: EventType;
  raw_log: string;
  raw_sha256: string;
  source_file: string;
  line_number: number;
  method: string | null;
  path: string | null;
  query: string | null;
  decoded_target: string | null;
  status_code: number | null;
  user_agent: string | null;
  username: string | null;
  payload_signature: string | null;
  duplicate_of: string | null;
}

export interface EvidenceItem {
  event_id: string;
  timestamp: Timestamp;
  source_file: string;
  line_number: number;
  raw_log: string;
  raw_sha256: string;
  duplicate_of: string | null;
}

export interface Finding {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  risk_points: number;
  source_ip: string;
  target: string;
  log_source: LogSource;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  mitre_note: string | null;
  attack_stage: string | null;
  timestamp: Timestamp;
  first_seen: Timestamp;
  last_seen: Timestamp;
  event_ids: string[];
  evidence: EvidenceItem[];
  payload_signatures: string[];
  matched_conditions: string[];
  detection_reason: string;
  matched_rule_yaml: string;
  rule_sha256: string;
  score_contribution: number;
  status: Status;
  alert_reason: AlertReason | null;
}

export interface TimelineEntry {
  timestamp: Timestamp;
  entry_type: "event" | "finding";
  ref_id: string;
  source_ip: string;
  target: string;
  summary: string;
}

export interface ScoreItem {
  rule_id: string;
  risk_points: number;
  counted_findings: number;
  capped_findings: number;
  subtotal: number;
}

export interface Actor {
  source_ip: string;
  risk_score: number;
  risk_level: RiskLevel;
  status: Status;
  finding_ids: string[];
  event_ids: string[];
  campaign_ids: string[];
  timeline: TimelineEntry[];
  first_seen: Timestamp;
  last_seen: Timestamp;
  targets: string[];
  score_breakdown: ScoreItem[];
}

export interface CorrelationEvidence {
  evidence_type: CorrelationEvidenceType;
  weight: number;
  description: string;
}

export interface CorrelationEdge {
  ip_a: string;
  ip_b: string;
  target: string;
  finding_id_a: string;
  finding_id_b: string;
  score: number;
  raw_score: number;
  confidence_level: ConfidenceLevel;
  evidence: CorrelationEvidence[];
  detected_at: Timestamp;
}

export interface Campaign {
  campaign_id: string;
  target: string;
  actor_ips: string[];
  finding_ids: string[];
  confidence_score: number;
  confidence_level: ConfidenceLevel;
  confidence_reason: string;
  edges: CorrelationEdge[];
  spanning_edges: CorrelationEdge[];
  first_seen: Timestamp;
  last_seen: Timestamp;
  formed_at: Timestamp;
}

export interface ParseError {
  source_file: string;
  line_number: number;
  reason: string;
  raw_log: string;
  detail: string;
}

export interface SkippedLine {
  source_file: string;
  line_number: number;
  reason: string;
}

export interface AlertRef {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  source_ip: string;
  target: string;
  timestamp: Timestamp;
  alert_reason: AlertReason | null;
}

export interface RuleSummary {
  rule_id: string;
  title: string;
  severity: Severity;
  risk_points: number;
  source_file: string;
  source_sha256: string;
}

export interface Configuration {
  dedup: { window_seconds: number; max_windows_per_rule: number };
  risk: {
    levels: Record<RiskLevel, number>;
    alert_escalation_score: number;
    alert_severities: Severity[];
  };
  correlation: {
    window_seconds: number;
    campaign_threshold: number;
    weights: Record<CorrelationEvidenceType, number>;
    confidence_levels: Record<ConfidenceLevel, number>;
    kill_chain_order: string[];
  };
}

export interface Metadata {
  project: string;
  schema_version: string;
  engine_version: string;
  ruleset_version: string;
  generated_at: Timestamp;
  scenario: { scenario_id: string; title: string; description: string | null };
  timestamp_timezone: string;
  configuration: Configuration;
  rules: RuleSummary[];
}

export interface Summary {
  total_events: number;
  matched_events: number;
  total_findings: number;
  total_alerts: number;
  total_actors: number;
  total_campaigns: number;
  total_parse_errors: number;
  total_skipped_lines: number;
  total_correlation_edges: number;
}

export interface AnalysisOutput {
  metadata: Metadata;
  summary: Summary;
  actors: Actor[];
  campaigns: Campaign[];
  findings: Finding[];
  alerts: AlertRef[];
  timeline: TimelineEntry[];
  parse_errors: ParseError[];
  skipped_lines: SkippedLine[];
  events: NormalizedEvent[];
  correlation_edges: CorrelationEdge[];
}

export interface ScenarioIndexEntry {
  scenario_id: string;
  title: string;
  description: string | null;
  file: string;
  summary: Summary;
}

export interface ScenarioIndex {
  schema_version: string;
  generated_at: Timestamp;
  scenarios: ScenarioIndexEntry[];
}

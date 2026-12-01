// Replay model for approach A: the whole dashboard shows the investigation as of a time T.
//
// Nothing here detects, scores or correlates. It sorts the exported records once,
// shows those whose time is <= T, sums the exported `score_contribution` values per
// actor, and applies the exported risk levels and escalation threshold.
//
// The clock is a pure reducer. Each tick adds a fixed amount of simulated time, so the
// sequence of states depends only on the number of ticks, never on wall-clock time.

import type {
  Actor,
  AnalysisOutput,
  Campaign,
  CorrelationEdge,
  Finding,
  NormalizedEvent,
  RiskLevel,
  Severity,
  Status,
} from "../../utils/analysisTypes";

export const TICK_INTERVAL_MS = 100;
/** Simulated time per tick at 1x: 3 s per 100 ms of real time, i.e. 30 s per second. */
export const SIMULATED_MS_PER_TICK = 3000;
export const SPEEDS = [1, 2, 5] as const;
export type Speed = (typeof SPEEDS)[number];

export function toMs(timestamp: string): number {
  const value = Date.parse(timestamp);
  if (Number.isNaN(value)) throw new Error(`Invalid timestamp ${JSON.stringify(timestamp)}`);
  return value;
}

// --------------------------------------------------------------------------- IP order

function ipValue(ip: string): [number, bigint] {
  if (!ip.includes(":")) {
    return [4, ip.split(".").reduce((acc, part) => (acc << 8n) + BigInt(Number(part)), 0n)];
  }
  let groups = ip;
  const dotted = ip.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const [a, b, c, d] = dotted[1]!.split(".").map(Number) as [number, number, number, number];
    groups = ip.slice(0, -dotted[1]!.length) + `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = "", tail] = groups.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const filled = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
  return [6, filled.reduce((acc, group) => (acc << 16n) + BigInt(parseInt(group || "0", 16)), 0n)];
}

/** Numeric IP order, IPv4 before IPv6 (192.0.2.9 before 192.0.2.10), like the engine. */
export function compareIp(a: string, b: string): number {
  const [versionA, valueA] = ipValue(a);
  const [versionB, valueB] = ipValue(b);
  if (versionA !== versionB) return versionA - versionB;
  return valueA < valueB ? -1 : valueA > valueB ? 1 : 0;
}

// --------------------------------------------------------------------------- index

interface Timed<T> {
  t: number;
  key: string;
  item: T;
}

export interface ReplayRange {
  start: number;
  end: number;
}

export interface ReplayIndex {
  range: ReplayRange;
  events: Timed<NormalizedEvent>[];
  findings: Timed<Finding>[];
  campaigns: Timed<Campaign>[];
  edges: Timed<CorrelationEdge>[];
  actors: { actor: Actor; firstEventMs: number }[];
  levels: [RiskLevel, number][];
  escalationScore: number;
}

function sortTimed<T>(items: T[], time: (item: T) => string, key: (item: T) => string): Timed<T>[] {
  return items
    .map((item) => ({ t: toMs(time(item)), key: key(item), item }))
    .sort((a, b) => a.t - b.t || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/** Sort every record by time once, so each snapshot is a few binary searches. */
export function buildReplayIndex(analysis: AnalysisOutput): ReplayIndex {
  const events = sortTimed(analysis.events, (e) => e.timestamp, (e) => e.event_id);
  const findings = sortTimed(analysis.findings, (f) => f.timestamp, (f) => f.finding_id);
  const campaigns = sortTimed(analysis.campaigns, (c) => c.formed_at, (c) => c.campaign_id);
  const edges = sortTimed(analysis.correlation_edges, (e) => e.detected_at, (e) => `${e.target}|${e.ip_a}|${e.ip_b}`);

  const firstEvent = new Map<string, number>();
  events.forEach(({ t, item }) => {
    if (!firstEvent.has(item.source_ip)) firstEvent.set(item.source_ip, t);
  });

  const lasts = [events, findings, campaigns, edges].map((list) => list[list.length - 1]?.t).filter((t) => t !== undefined);
  const start = events[0]?.t ?? Math.min(...lasts, 0);
  const end = Math.max(start, ...lasts);

  const levels = (Object.entries(analysis.metadata.configuration.risk.levels) as [RiskLevel, number][]).sort(
    (a, b) => a[1] - b[1],
  );
  return {
    range: { start, end },
    events,
    findings,
    campaigns,
    edges,
    actors: analysis.actors.map((actor) => ({
      actor,
      firstEventMs: firstEvent.get(actor.source_ip) ?? toMs(actor.first_seen),
    })),
    levels,
    escalationScore: analysis.metadata.configuration.risk.alert_escalation_score,
  };
}

/** Number of items with time <= t (items are sorted by time). */
function countUpTo<T>(items: Timed<T>[], t: number): number {
  let low = 0;
  let high = items.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (items[middle]!.t <= t) low = middle + 1;
    else high = middle;
  }
  return low;
}

export function classifyRisk(score: number, levels: [RiskLevel, number][]): RiskLevel {
  let level = levels[0]?.[0] ?? "LOW";
  for (const [candidate, minimum] of levels) if (score >= minimum) level = candidate;
  return level;
}

// --------------------------------------------------------------------------- snapshot

export interface FindingAtT extends Finding {
  statusAtT: Status;
}

export interface ActorAtT extends Actor {
  scoreAtT: number;
  levelAtT: RiskLevel;
  statusAtT: Status;
  findingIdsAtT: string[];
  campaignIdsAtT: string[];
}

export interface ReplayCounts {
  events: number;
  findings: number;
  alerts: number;
  actors: number;
  campaigns: number;
}

export interface ReplaySnapshot {
  t: number;
  events: NormalizedEvent[];
  findings: FindingAtT[];
  campaigns: Campaign[];
  edges: CorrelationEdge[];
  actors: ActorAtT[];
  counts: ReplayCounts;
}

function findingStatusAt(finding: Finding, actorScore: number, escalationScore: number): Status {
  if (finding.alert_reason === "actor_risk") return actorScore >= escalationScore ? "ALERT" : "OBSERVED";
  return finding.status;
}

/** Everything visible at time t: records with time <= t, and actors as of t. */
export function snapshotAt(index: ReplayIndex, t: number): ReplaySnapshot {
  const visible = <T>(list: Timed<T>[]) => list.slice(0, countUpTo(list, t)).map((entry) => entry.item);
  const events = visible(index.events);
  const visibleFindings = visible(index.findings);
  const campaigns = visible(index.campaigns);
  const edges = visible(index.edges);

  const scores = new Map<string, number>();
  visibleFindings.forEach((f) => scores.set(f.source_ip, (scores.get(f.source_ip) ?? 0) + f.score_contribution));
  const findings: FindingAtT[] = visibleFindings.map((f) => ({
    ...f,
    statusAtT: findingStatusAt(f, scores.get(f.source_ip) ?? 0, index.escalationScore),
  }));

  const findingsByIp = new Map<string, FindingAtT[]>();
  findings.forEach((f) => findingsByIp.set(f.source_ip, [...(findingsByIp.get(f.source_ip) ?? []), f]));
  const campaignsByIp = new Map<string, string[]>();
  campaigns.forEach((c) => c.actor_ips.forEach((ip) => campaignsByIp.set(ip, [...(campaignsByIp.get(ip) ?? []), c.campaign_id])));

  const actors: ActorAtT[] = index.actors
    .filter(({ firstEventMs }) => firstEventMs <= t)
    .map(({ actor }): ActorAtT => {
      const own = findingsByIp.get(actor.source_ip) ?? [];
      const score = scores.get(actor.source_ip) ?? 0;
      return {
        ...actor,
        scoreAtT: score,
        levelAtT: classifyRisk(score, index.levels),
        statusAtT: own.some((f) => f.statusAtT === "ALERT") ? "ALERT" : "OBSERVED",
        findingIdsAtT: own.map((f) => f.finding_id),
        campaignIdsAtT: [...(campaignsByIp.get(actor.source_ip) ?? [])].sort(),
      };
    })
    .sort((a, b) => b.scoreAtT - a.scoreAtT || compareIp(a.source_ip, b.source_ip));

  return {
    t,
    events,
    findings,
    campaigns,
    edges,
    actors,
    counts: {
      events: events.length,
      findings: findings.length,
      alerts: findings.filter((f) => f.statusAtT === "ALERT").length,
      actors: actors.length,
      campaigns: campaigns.length,
    },
  };
}

// --------------------------------------------------------------------------- spine

export interface SpineData {
  buckets: { start: number; end: number; count: number }[];
  maxCount: number;
  findings: { t: number; position: number; severity: Severity; finding_id: string; rule_id: string; title: string; source_ip: string }[];
  campaigns: { t: number; position: number; campaign_id: string }[];
}

/** One bucket per minute, between 10 and 120 buckets. */
export function bucketCountFor(range: ReplayRange): number {
  return Math.min(120, Math.max(10, Math.ceil((range.end - range.start) / 60_000)));
}

export function spineData(index: ReplayIndex, bucketCount: number): SpineData {
  const { start, end } = index.range;
  const span = Math.max(1, end - start);
  const position = (t: number) => Math.min(1, Math.max(0, (t - start) / span));
  const buckets = Array.from({ length: bucketCount }, (_, i) => ({
    start: start + (span * i) / bucketCount,
    end: start + (span * (i + 1)) / bucketCount,
    count: 0,
  }));
  index.events.forEach(({ t }) => {
    buckets[Math.min(bucketCount - 1, Math.floor(position(t) * bucketCount))]!.count += 1;
  });
  return {
    buckets,
    maxCount: Math.max(1, ...buckets.map((b) => b.count)),
    findings: index.findings.map(({ t, item }) => ({
      t,
      position: position(t),
      severity: item.severity,
      finding_id: item.finding_id,
      rule_id: item.rule_id,
      title: item.title,
      source_ip: item.source_ip,
    })),
    campaigns: index.campaigns.map(({ t, item }) => ({ t, position: position(t), campaign_id: item.campaign_id })),
  };
}

// --------------------------------------------------------------------------- clock

export interface ClockState {
  t: number;
  playing: boolean;
  speed: Speed;
  range: ReplayRange;
}

export type ClockAction =
  | { type: "play" }
  | { type: "pause" }
  | { type: "reset" }
  | { type: "tick" }
  | { type: "seek"; t: number }
  | { type: "speed"; speed: Speed };

/** On load the dashboard shows the full picture: T at the end, paused. */
export function initialClock(range: ReplayRange): ClockState {
  return { t: range.end, playing: false, speed: 1, range };
}

export function clockReducer(state: ClockState, action: ClockAction): ClockState {
  const beforeStart = state.range.start - 1;
  switch (action.type) {
    case "play":
      return state.t >= state.range.end ? { ...state, t: beforeStart, playing: true } : { ...state, playing: true };
    case "pause":
      return state.playing ? { ...state, playing: false } : state;
    case "reset":
      return { ...state, t: beforeStart, playing: false };
    case "tick": {
      if (!state.playing) return state;
      const next = state.t + state.speed * SIMULATED_MS_PER_TICK;
      return next >= state.range.end ? { ...state, t: state.range.end, playing: false } : { ...state, t: next };
    }
    case "seek":
      return { ...state, t: Math.min(state.range.end, Math.max(beforeStart, Math.round(action.t))) };
    case "speed":
      return { ...state, speed: action.speed };
  }
}

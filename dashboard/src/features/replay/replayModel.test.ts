import { describe, expect, it } from "vitest";
import scenarioFixture from "../../fixtures/scenario_3_coordinated_attack.json";
import type { AnalysisOutput } from "../../utils/analysisTypes";
import {
  SIMULATED_MS_PER_TICK,
  buildReplayIndex,
  clockReducer,
  compareIp,
  initialClock,
  snapshotAt,
  spineData,
  toMs,
  type ClockAction,
  type ClockState,
} from "./replayModel";

const ANALYSIS = scenarioFixture as unknown as AnalysisOutput;
const INDEX = buildReplayIndex(ANALYSIS);
const clone = (): AnalysisOutput => JSON.parse(JSON.stringify(scenarioFixture)) as AnalysisOutput;
const at = (clock: string) => toMs(`2026-12-03T${clock}Z`);
const run = (state: ClockState, ...actions: ClockAction[]) => actions.reduce(clockReducer, state);
const ticks = (count: number): ClockAction[] => Array.from({ length: count }, () => ({ type: "tick" }) as const);

/**
 * Every id in the order it is revealed. Items revealed by the same tick are ordered by
 * (time, kind, id), the order the replay presents them in, so a faster speed may reveal
 * more per tick but must never reveal anything earlier than something that precedes it.
 */
function revealOrder(speed: 1 | 2 | 5): string[] {
  let state = run(initialClock(INDEX.range), { type: "reset" }, { type: "speed", speed }, { type: "play" });
  const seen = new Set<string>();
  const order: string[] = [];
  while (state.playing) {
    state = clockReducer(state, { type: "tick" });
    const snapshot = snapshotAt(INDEX, state.t);
    const items: [number, number, string][] = [
      ...snapshot.events.map((e) => [toMs(e.timestamp), 0, e.event_id] as [number, number, string]),
      ...snapshot.findings.map((f) => [toMs(f.timestamp), 1, f.finding_id] as [number, number, string]),
      ...snapshot.campaigns.map((c) => [toMs(c.formed_at), 2, c.campaign_id] as [number, number, string]),
    ];
    items
      .filter(([, , id]) => !seen.has(id))
      .sort((a, b) => a[0] - b[0] || a[1] - b[1] || (a[2] < b[2] ? -1 : 1))
      .forEach(([, , id]) => {
        seen.add(id);
        order.push(id);
      });
  }
  return order;
}

describe("replay range and initial state", () => {
  it("spans the first event to the last item and starts at the end, paused", () => {
    expect(INDEX.range.start).toBe(at("07:00:00"));
    expect(INDEX.range.end).toBe(at("07:29:22"));
    expect(initialClock(INDEX.range)).toEqual({ t: INDEX.range.end, playing: false, speed: 1, range: INDEX.range });
  });

  it("shows the full picture at the end, equal to the engine summary", () => {
    const counts = snapshotAt(INDEX, INDEX.range.end).counts;
    const { summary } = ANALYSIS;
    expect(counts).toEqual({
      events: summary.total_events,
      findings: summary.total_findings,
      alerts: summary.total_alerts,
      actors: summary.total_actors,
      campaigns: summary.total_campaigns,
    });
  });
});

describe("brief §15 requirements", () => {
  it("1. replays the same JSON: every visible record is an exported record", () => {
    const snapshot = snapshotAt(INDEX, INDEX.range.end);
    expect(new Set(snapshot.events.map((e) => e.event_id))).toEqual(new Set(ANALYSIS.events.map((e) => e.event_id)));
    expect(snapshot.campaigns).toEqual(ANALYSIS.campaigns);
  });

  it("2. runs no detection: findings are exactly the exported findings", () => {
    const snapshot = snapshotAt(INDEX, INDEX.range.end);
    expect(snapshot.findings.map((f) => f.finding_id).sort()).toEqual(ANALYSIS.findings.map((f) => f.finding_id).sort());
    snapshot.findings.forEach((f) => expect(f.statusAtT).toBe(f.status));
  });

  it("3. reveals events chronologically", () => {
    const times = snapshotAt(INDEX, at("07:15:00")).events.map((e) => toMs(e.timestamp));
    expect(times).toEqual([...times].sort((a, b) => a - b));
    expect(times.every((t) => t <= at("07:15:00"))).toBe(true);
  });

  it("4. orders events with the same timestamp by event_id", () => {
    const events = snapshotAt(INDEX, INDEX.range.end).events;
    events.slice(1).forEach((event, i) => {
      const previous = events[i]!;
      if (previous.timestamp === event.timestamp) expect(previous.event_id < event.event_id).toBe(true);
    });
  });

  it("5. shows a finding only once the events that triggered it are visible", () => {
    for (const finding of ANALYSIS.findings) {
      const detected = toMs(finding.timestamp);
      expect(snapshotAt(INDEX, detected - 1).findings.some((f) => f.finding_id === finding.finding_id)).toBe(false);
      const snapshot = snapshotAt(INDEX, detected);
      expect(snapshot.findings.some((f) => f.finding_id === finding.finding_id)).toBe(true);
      const visible = new Set(snapshot.events.map((e) => e.event_id));
      finding.evidence.filter((e) => toMs(e.timestamp) <= detected).forEach((e) => expect(visible.has(e.event_id)).toBe(true));
    }
  });

  it("6. shows a campaign only when the findings that form it are visible", () => {
    const campaign = ANALYSIS.campaigns[0]!;
    const formed = toMs(campaign.formed_at);
    expect(formed).toBe(at("07:08:20"));
    expect(snapshotAt(INDEX, formed - 1).campaigns).toEqual([]);
    const snapshot = snapshotAt(INDEX, formed);
    expect(snapshot.campaigns.map((c) => c.campaign_id)).toEqual([campaign.campaign_id]);
    const visible = new Set(snapshot.findings.map((f) => f.finding_id));
    campaign.finding_ids.forEach((id) => expect(visible.has(id)).toBe(true));
  });

  it("7. pause stops progression", () => {
    const paused = run(initialClock(INDEX.range), { type: "reset" }, { type: "play" }, ...ticks(3), { type: "pause" });
    expect(run(paused, ...ticks(10))).toEqual(paused);
  });

  it("8. reset returns to the initial replay state: before the first event, paused, nothing visible", () => {
    const state = run(initialClock(INDEX.range), { type: "reset" }, { type: "play" }, ...ticks(40), { type: "reset" });
    expect(state).toMatchObject({ t: INDEX.range.start - 1, playing: false });
    expect(snapshotAt(INDEX, state.t).counts).toEqual({ events: 0, findings: 0, alerts: 0, actors: 0, campaigns: 0 });
  });

  it("9. changing speed never changes the order", () => {
    expect(revealOrder(5)).toEqual(revealOrder(1));
    expect(revealOrder(2)).toEqual(revealOrder(1));
  });

  it("10. uses a deterministic simulated clock: N ticks move T by N × speed × 3 s", () => {
    const start = run(initialClock(INDEX.range), { type: "reset" }, { type: "speed", speed: 2 }, { type: "play" });
    expect(run(start, ...ticks(7)).t).toBe(start.t + 7 * 2 * SIMULATED_MS_PER_TICK);
    expect(SIMULATED_MS_PER_TICK).toBe(3000);
  });
});

describe("clock controls", () => {
  it("stops at the end and restarts from the start when played again", () => {
    const ended = run(initialClock(INDEX.range), { type: "reset" }, { type: "speed", speed: 5 }, { type: "play" }, ...ticks(500));
    expect(ended).toMatchObject({ t: INDEX.range.end, playing: false });
    expect(clockReducer(ended, { type: "play" })).toMatchObject({ t: INDEX.range.start - 1, playing: true });
  });

  it("seeks within the range", () => {
    const state = initialClock(INDEX.range);
    expect(clockReducer(state, { type: "seek", t: at("07:05:00") }).t).toBe(at("07:05:00"));
    expect(clockReducer(state, { type: "seek", t: 0 }).t).toBe(INDEX.range.start - 1);
    expect(clockReducer(state, { type: "seek", t: Number.MAX_SAFE_INTEGER }).t).toBe(INDEX.range.end);
  });
});

describe("risk as of T", () => {
  const actorAt = (clock: string, ip: string) => snapshotAt(INDEX, at(clock)).actors.find((a) => a.source_ip === ip);

  it("grows with the actor's findings", () => {
    expect(actorAt("07:00:00", "203.0.113.70")).toMatchObject({ scoreAtT: 15, levelAtT: "LOW", statusAtT: "OBSERVED" });
    expect(actorAt("07:02:00", "203.0.113.70")).toMatchObject({ scoreAtT: 45, levelAtT: "HIGH", statusAtT: "ALERT" });
    expect(actorAt("07:05:00", "198.51.100.90")).toMatchObject({ scoreAtT: 0, statusAtT: "OBSERVED" });
    expect(actorAt("07:06:00", "198.51.100.90")).toMatchObject({ scoreAtT: 15, levelAtT: "LOW", statusAtT: "ALERT" });
  });

  it("hides an actor until its first event", () => {
    expect(actorAt("07:10:59", "192.0.2.99")).toBeUndefined();
    expect(actorAt("07:11:00", "192.0.2.99")).toBeDefined();
  });

  it("matches the engine for every actor at the end", () => {
    const actors = snapshotAt(INDEX, INDEX.range.end).actors;
    expect(actors.map((a) => [a.source_ip, a.scoreAtT, a.levelAtT, a.statusAtT, a.campaignIdsAtT])).toEqual(
      ANALYSIS.actors.map((a) => [a.source_ip, a.risk_score, a.risk_level, a.status, a.campaign_ids]),
    );
  });

  it("applies actor-risk escalation only once the score reaches the threshold", () => {
    const analysis = clone();
    analysis.metadata.configuration.risk.alert_escalation_score = 40;
    const recon = analysis.findings.find((f) => f.source_ip === "203.0.113.70" && f.rule_id === "TL-001")!;
    recon.status = "ALERT";
    recon.alert_reason = "actor_risk";
    const index = buildReplayIndex(analysis);
    const statusAt = (clock: string) => snapshotAt(index, at(clock)).findings.find((f) => f.finding_id === recon.finding_id)?.statusAtT;
    expect(statusAt("07:00:00")).toBe("OBSERVED"); // score 15 < 40
    expect(statusAt("07:02:00")).toBe("ALERT"); // score 45 >= 40
  });
});

describe("spine data", () => {
  it("buckets every event and places every finding and campaign", () => {
    const spine = spineData(INDEX, 30);
    expect(spine.buckets).toHaveLength(30);
    expect(spine.buckets.reduce((sum, b) => sum + b.count, 0)).toBe(ANALYSIS.events.length);
    expect(spine.findings).toHaveLength(ANALYSIS.findings.length);
    expect(spine.campaigns.map((c) => c.t)).toEqual([at("07:08:20")]);
    spine.findings.forEach((f) => expect(f.position).toBeGreaterThanOrEqual(0));
    spine.findings.forEach((f) => expect(f.position).toBeLessThanOrEqual(1));
  });
});

describe("compareIp", () => {
  it("sorts IPv4 numerically, then IPv6", () => {
    const ips = ["203.0.113.70", "2001:db8::1", "192.0.2.10", "192.0.2.9", "2001:db8::a", "198.51.100.90"];
    expect([...ips].sort(compareIp)).toEqual(["192.0.2.9", "192.0.2.10", "198.51.100.90", "203.0.113.70", "2001:db8::1", "2001:db8::a"]);
  });
});

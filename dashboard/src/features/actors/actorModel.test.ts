import { describe, expect, it } from "vitest";
import scenarioFixture from "../../fixtures/scenario_3_coordinated_attack.json";
import type { AnalysisOutput } from "../../utils/analysisTypes";
import { buildReplayIndex, snapshotAt, toMs } from "../replay/replayModel";
import { attackOf, breakdownAt, timelineAt } from "./actorModel";

const ANALYSIS = scenarioFixture as unknown as AnalysisOutput;
const INDEX = buildReplayIndex(ANALYSIS);
const at = (clock: string) => toMs(`2026-12-03T${clock}Z`);
const findingsOf = (ip: string, t: number) => snapshotAt(INDEX, t).findings.filter((f) => f.source_ip === ip);

describe("breakdownAt", () => {
  it("equals the engine's score breakdown at the end, for every actor", () => {
    for (const actor of ANALYSIS.actors) {
      expect(breakdownAt(findingsOf(actor.source_ip, INDEX.range.end))).toEqual(actor.score_breakdown);
    }
  });

  it("only counts findings visible at T", () => {
    expect(breakdownAt(findingsOf("203.0.113.70", at("07:00:00")))).toEqual([
      { rule_id: "TL-001", risk_points: 5, counted_findings: 1, capped_findings: 0, subtotal: 5 },
      { rule_id: "TL-004", risk_points: 10, counted_findings: 1, capped_findings: 0, subtotal: 10 },
    ]);
  });
});

describe("timelineAt", () => {
  it("keeps the actor's timeline up to T, in order", () => {
    const actor = ANALYSIS.actors.find((a) => a.source_ip === "198.51.100.90")!;
    const entries = timelineAt(actor, at("07:06:00"));
    expect(entries.at(-1)).toMatchObject({ entry_type: "finding", summary: "TL-002 SSH brute force (HIGH, ALERT)" });
    expect(entries.every((e) => toMs(e.timestamp) <= at("07:06:00"))).toBe(true);
    expect(timelineAt(actor, INDEX.range.end)).toEqual(actor.timeline);
  });
});

describe("attackOf", () => {
  it("lists distinct techniques and notes for unmapped rules", () => {
    const attack = attackOf(findingsOf("192.0.2.80", INDEX.range.end));
    expect(attack.techniques).toEqual([{ tactic: "TA0001", technique: "T1190", rules: ["TL-003"] }]);
    expect(attack.unmapped.map((u) => u.rule_id)).toEqual(["TL-004"]);
    expect(attack.unmapped[0]!.note).toMatch(/User-Agent identifies tooling/);
  });
});

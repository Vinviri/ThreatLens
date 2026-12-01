// Actor details as of replay time T, derived only from exported findings.

import type { Actor, ScoreItem, TimelineEntry } from "../../utils/analysisTypes";
import { toMs, type FindingAtT } from "../replay/replayModel";

/** Per-rule score breakdown from the visible findings; equals the engine's at the end. */
export function breakdownAt(findings: FindingAtT[]): ScoreItem[] {
  const byRule = new Map<string, FindingAtT[]>();
  findings.forEach((f) => byRule.set(f.rule_id, [...(byRule.get(f.rule_id) ?? []), f]));
  return [...byRule.keys()].sort().map((ruleId) => {
    const ruleFindings = byRule.get(ruleId)!;
    const counted = ruleFindings.filter((f) => f.score_contribution > 0).length;
    return {
      rule_id: ruleId,
      risk_points: ruleFindings[0]!.risk_points,
      counted_findings: counted,
      capped_findings: ruleFindings.length - counted,
      subtotal: ruleFindings.reduce((sum, f) => sum + f.score_contribution, 0),
    };
  });
}

/** The actor's engine timeline, cut at T. */
export function timelineAt(actor: Actor, t: number): TimelineEntry[] {
  return actor.timeline.filter((entry) => toMs(entry.timestamp) <= t);
}

export interface AttackSummary {
  techniques: { tactic: string | null; technique: string; rules: string[] }[];
  unmapped: { rule_id: string; note: string }[];
}

/** Distinct ATT&CK techniques of the findings, plus rules that deliberately have none. */
export function attackOf(findings: FindingAtT[]): AttackSummary {
  const techniques = new Map<string, { tactic: string | null; technique: string; rules: Set<string> }>();
  const unmapped = new Map<string, string>();
  findings.forEach((f) => {
    if (f.mitre_technique) {
      const entry = techniques.get(f.mitre_technique) ?? { tactic: f.mitre_tactic, technique: f.mitre_technique, rules: new Set() };
      entry.rules.add(f.rule_id);
      techniques.set(f.mitre_technique, entry);
    } else {
      unmapped.set(f.rule_id, f.mitre_note ?? "No ATT&CK technique is assigned to this rule.");
    }
  });
  return {
    techniques: [...techniques.values()]
      .sort((a, b) => a.technique.localeCompare(b.technique))
      .map((t) => ({ tactic: t.tactic, technique: t.technique, rules: [...t.rules].sort() })),
    unmapped: [...unmapped.entries()].sort().map(([rule_id, note]) => ({ rule_id, note })),
  };
}

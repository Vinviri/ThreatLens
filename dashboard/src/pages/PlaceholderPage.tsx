import type { AnalysisOutput } from "../utils/analysisTypes";
import type { View } from "../hooks/useHashRoute";
import { plural } from "../utils/format";

// Temporary content until the real views land (P3-3 and P3-4). It shows the final totals
// so the shell can be checked against the engine output.
const DESCRIPTIONS: Record<View, (analysis: AnalysisOutput) => string> = {
  overview: (a) =>
    `${plural(a.summary.total_events, "event")}, ${plural(a.summary.total_findings, "finding")}, ` +
    `${plural(a.summary.total_alerts, "alert")}, ${plural(a.summary.total_actors, "actor")}, ` +
    `${plural(a.summary.total_campaigns, "campaign")}.`,
  actors: (a) => `${plural(a.actors.length, "actor")}, ${a.actors.filter((x) => x.status === "ALERT").length} with alerts.`,
  campaigns: (a) => `${plural(a.campaigns.length, "campaign")} from ${plural(a.correlation_edges.length, "correlation edge")}.`,
  "parse-log": (a) => `${plural(a.parse_errors.length, "parse error")}, ${plural(a.skipped_lines.length, "skipped line")}.`,
};

export function PlaceholderPage({ view, analysis }: { view: View; analysis: AnalysisOutput }) {
  return (
    <div className="p-4">
      <p className="text-sm">{DESCRIPTIONS[view](analysis)}</p>
      <p className="mt-1 text-xs text-ink-2">The detailed view is built in a later session.</p>
    </div>
  );
}

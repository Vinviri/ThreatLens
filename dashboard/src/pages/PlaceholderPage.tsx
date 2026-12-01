import { useReplay } from "../features/replay/ReplayContext";
import type { View } from "../hooks/useHashRoute";
import type { AnalysisOutput } from "../utils/analysisTypes";
import { plural } from "../utils/format";

// Temporary content until the real views land (P3-3 and P3-4). The overview line already
// follows the replay time, so the shell shows approach A working end to end.
export function PlaceholderPage({ view, analysis }: { view: View; analysis: AnalysisOutput }) {
  const { counts } = useReplay().snapshot;
  const descriptions: Record<View, string> = {
    overview:
      `${plural(counts.events, "event")}, ${plural(counts.findings, "finding")}, ${plural(counts.alerts, "alert")}, ` +
      `${plural(counts.actors, "actor")}, ${plural(counts.campaigns, "campaign")}.`,
    actors: `${plural(analysis.actors.length, "actor")}, ${analysis.actors.filter((x) => x.status === "ALERT").length} with alerts.`,
    campaigns: `${plural(analysis.campaigns.length, "campaign")} from ${plural(analysis.correlation_edges.length, "correlation edge")}.`,
    "parse-log": `${plural(analysis.parse_errors.length, "parse error")}, ${plural(analysis.skipped_lines.length, "skipped line")}.`,
  };
  return (
    <div className="p-4">
      {view === "overview" && <p className="mb-2 max-w-3xl text-sm text-ink-2">{analysis.metadata.scenario.description}</p>}
      <p className="text-sm">{descriptions[view]}</p>
      <p className="mt-1 text-xs text-ink-2">The detailed view is built in a later session.</p>
    </div>
  );
}

import type { AnalysisOutput } from "../utils/analysisTypes";
import { plural } from "../utils/format";

// Temporary content for the Campaigns and Parse log views until P3-4 builds them.
export function PlaceholderPage({ view, analysis }: { view: "campaigns" | "parse-log"; analysis: AnalysisOutput }) {
  const description =
    view === "campaigns"
      ? `${plural(analysis.campaigns.length, "campaign")} from ${plural(analysis.correlation_edges.length, "correlation edge")}.`
      : `${plural(analysis.parse_errors.length, "parse error")}, ${plural(analysis.skipped_lines.length, "skipped line")}.`;
  return (
    <div className="p-4">
      <p className="text-sm">{description}</p>
      <p className="mt-1 text-xs text-ink-2">The detailed view is built in a later session.</p>
    </div>
  );
}

import { FindingButton } from "../components/FindingButton";
import { Panel } from "../components/Panel";
import { RiskBar } from "../components/RiskBar";
import { StatusPill } from "../components/StatusPill";
import { CampaignGraph } from "../features/campaigns/CampaignGraph";
import { useReplay } from "../features/replay/ReplayContext";
import type { AnalysisOutput, RiskLevel } from "../utils/analysisTypes";
import { formatClock, plural } from "../utils/format";
import { confidenceText, riskMarks } from "../utils/levels";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "../utils/severity";

interface OverviewPageProps {
  analysis: AnalysisOutput;
  onOpenActor: (ip: string) => void;
  onOpenCampaign: (campaignId: string) => void;
  onOpenFinding: (findingId: string) => void;
}

export function OverviewPage({ analysis, onOpenActor, onOpenCampaign, onOpenFinding }: OverviewPageProps) {
  const { snapshot, clock, index } = useReplay();
  const marks = riskMarks(analysis);
  const levels = new Map<string, RiskLevel>(snapshot.actors.map((a) => [a.source_ip, a.levelAtT]));
  const withFindings = snapshot.actors.filter((a) => a.findingIdsAtT.length > 0);
  const quiet = snapshot.actors.length - withFindings.length;
  const detections = [...snapshot.findings].reverse();
  const stats: [string, number, string][] = [
    ["Events", snapshot.counts.events, ""],
    ["Findings", snapshot.counts.findings, ""],
    ["Alerts", snapshot.counts.alerts, snapshot.counts.alerts > 0 ? "text-high" : ""],
    ["Actors", snapshot.counts.actors, ""],
    ["Campaigns", snapshot.counts.campaigns, snapshot.counts.campaigns > 0 ? "text-link" : ""],
  ];

  return (
    <div className="flex flex-col gap-3 p-4">
      {analysis.metadata.scenario.description && (
        <p className="max-w-3xl text-sm text-ink-2">{analysis.metadata.scenario.description}</p>
      )}

      <dl aria-label="Totals at replay time" className="grid grid-cols-2 overflow-hidden rounded-lg border border-line sm:grid-cols-5">
        {stats.map(([label, value, tone]) => (
          <div key={label} className="border-line px-3.5 py-2.5 sm:border-l sm:first:border-l-0">
            <dt className="text-xs text-ink-2">{label}</dt>
            <dd className={`text-xl ${tone}`}>{value}</dd>
          </div>
        ))}
      </dl>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
        <Panel title="Actors by risk" aside="Risk score; marks at level thresholds">
          {withFindings.length === 0 ? (
            <p className="py-2 text-sm text-ink-2">No actor has findings yet.</p>
          ) : (
            <ul>
              {withFindings.map((actor) => (
                <li key={actor.source_ip} className="flex items-center gap-2.5 border-t border-line py-1.5 first:border-t-0">
                  <button
                    type="button"
                    onClick={() => onOpenActor(actor.source_ip)}
                    className="w-28 shrink-0 text-left font-mono text-[13px] hover:underline sm:w-32"
                  >
                    {actor.source_ip}
                  </button>
                  <RiskBar score={actor.scoreAtT} level={actor.levelAtT} marks={marks} className="w-16 sm:w-24" />
                  <span className="w-7 text-right text-sm">{actor.scoreAtT}</span>
                  <span className="hidden w-14 text-xs sm:inline" style={{ color: SEVERITY_COLOR[actor.levelAtT] }}>
                    {SEVERITY_LABEL[actor.levelAtT]}
                  </span>
                  <StatusPill status={actor.statusAtT} />
                </li>
              ))}
            </ul>
          )}
          {quiet > 0 && (
            <p className="mt-1 border-t border-line pt-1.5 text-xs text-ink-2">
              {plural(quiet, "more actor")} observed with no findings
            </p>
          )}
        </Panel>

        <Panel title="Campaign" aside={snapshot.campaigns[0] && confidenceText(snapshot.campaigns[0].confidence_score, snapshot.campaigns[0].confidence_level)}>
          {snapshot.campaigns.length > 0 ? (
            snapshot.campaigns.map((campaign) => (
              <div key={campaign.campaign_id}>
                <CampaignGraph campaign={campaign} levels={levels} />
                <p className="mt-1 text-xs text-ink-2">{campaign.confidence_reason}</p>
                <button
                  type="button"
                  onClick={() => onOpenCampaign(campaign.campaign_id)}
                  className="mt-2 rounded-md border border-line-strong bg-raised px-2.5 py-1 text-xs hover:border-ink-2"
                >
                  Open campaign <span className="font-mono">{campaign.campaign_id}</span>
                </button>
              </div>
            ))
          ) : (
            <NoCampaign analysis={analysis} replayStarted={clock.t >= index.range.start} />
          )}
        </Panel>
      </div>

      <Panel title="Detections" aside={detections.length > 0 ? "Newest first" : undefined}>
        {detections.length === 0 ? (
          <p className="py-2 text-sm text-ink-2">
            {analysis.findings.length === 0 ? "No detections in this scenario." : "No detections yet."}
          </p>
        ) : (
          <ol>
            {detections.map((finding) => (
              <li key={finding.finding_id} className="flex flex-wrap items-center gap-x-3 gap-y-0.5 border-t border-line py-1.5 text-sm first:border-t-0">
                <span className="w-16 text-ink-2">{formatClock(finding.timestamp)}</span>
                <span className="w-14 text-xs" style={{ color: SEVERITY_COLOR[finding.severity] }}>
                  {SEVERITY_LABEL[finding.severity]}
                </span>
                <FindingButton findingId={finding.finding_id} onOpen={onOpenFinding} className="min-w-0 flex-1">
                  <span className="text-ink-2">{finding.rule_id}</span> {finding.title}
                </FindingButton>
                <button type="button" onClick={() => onOpenActor(finding.source_ip)} className="font-mono text-[13px] text-ink-2 hover:text-ink hover:underline">
                  {finding.source_ip}
                </button>
                {finding.statusAtT === "ALERT" && <StatusPill status="ALERT" />}
              </li>
            ))}
          </ol>
        )}
      </Panel>
    </div>
  );
}

function NoCampaign({ analysis, replayStarted }: { analysis: AnalysisOutput; replayStarted: boolean }) {
  const upcoming = analysis.campaigns[0];
  if (upcoming) {
    return (
      <p className="py-2 text-sm text-ink-2">
        No campaign yet. One forms at {formatClock(upcoming.formed_at)} UTC{replayStarted ? "" : " in this scenario"}.
      </p>
    );
  }
  const threshold = analysis.metadata.configuration.correlation.campaign_threshold;
  const strongest = Math.max(0, ...analysis.correlation_edges.map((e) => e.score));
  return (
    <p className="py-2 text-sm text-ink-2">
      No campaign. No pair of actors reached the correlation threshold of {threshold}
      {analysis.correlation_edges.length > 0 ? `; the strongest link scored ${strongest}.` : "."}
    </p>
  );
}

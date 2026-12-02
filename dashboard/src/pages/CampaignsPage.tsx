import { FindingButton } from "../components/FindingButton";
import { Panel } from "../components/Panel";
import { CorrelationGraph, graphLabel, type EdgeKind, type GraphEdge } from "../features/campaigns/CorrelationGraph";
import { useReplay } from "../features/replay/ReplayContext";
import { compareIp } from "../features/replay/replayModel";
import type { AnalysisOutput, Campaign, CorrelationEdge, CorrelationEvidenceType, Finding, RiskLevel } from "../utils/analysisTypes";
import { formatClock } from "../utils/format";
import { confidenceText } from "../utils/levels";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "../utils/severity";

const EVIDENCE_LABEL: Record<CorrelationEvidenceType, string> = {
  same_target: "Same target",
  temporal_proximity: "Close in time",
  kill_chain_handoff: "Kill-chain handoff",
  shared_payload_signature: "Identical payload",
};

interface CampaignsPageProps {
  analysis: AnalysisOutput;
  selectedCampaignId: string | null;
  onSelectCampaign: (campaignId: string) => void;
  onOpenActor: (ip: string) => void;
  onOpenFinding: (findingId: string) => void;
}

export function CampaignsPage({ analysis, selectedCampaignId, onSelectCampaign, onOpenActor, onOpenFinding }: CampaignsPageProps) {
  const { snapshot } = useReplay();
  const threshold = analysis.metadata.configuration.correlation.campaign_threshold;
  const campaign = snapshot.campaigns.find((c) => c.campaign_id === selectedCampaignId) ?? snapshot.campaigns[0] ?? null;
  const edges = snapshot.edges.filter((e) => campaign === null || e.target === campaign.target);
  const spanning = new Set(campaign?.spanning_edges.map((e) => `${e.ip_a}|${e.ip_b}`) ?? []);
  const kindOf = (edge: CorrelationEdge): EdgeKind =>
    spanning.has(`${edge.ip_a}|${edge.ip_b}`) ? "spanning" : edge.score >= threshold ? "strong" : "weak";
  const graphEdges: GraphEdge[] = edges.map((e) => ({ ip_a: e.ip_a, ip_b: e.ip_b, score: e.score, kind: kindOf(e) }));
  // Members first, side by side on the circle; actors outside the campaign after them.
  const members = campaign?.actor_ips ?? [];
  const others = [...new Set(edges.flatMap((e) => [e.ip_a, e.ip_b]))].filter((ip) => !members.includes(ip)).sort(compareIp);
  const ips = [...members, ...others];
  const levels = new Map<string, RiskLevel>(snapshot.actors.map((a) => [a.source_ip, a.levelAtT]));
  const findings = new Map<string, Finding>(analysis.findings.map((f) => [f.finding_id, f]));
  const strong = edges.filter((e) => e.score >= threshold).sort((a, b) => b.score - a.score || compareIp(a.ip_a, b.ip_a));
  const weak = edges.filter((e) => e.score < threshold).sort((a, b) => b.score - a.score || compareIp(a.ip_a, b.ip_a));

  return (
    <div className="flex flex-col gap-3 p-4">
      {snapshot.campaigns.length > 1 && (
        <div role="group" aria-label="Campaigns" className="flex flex-wrap gap-2">
          {snapshot.campaigns.map((c) => (
            <button
              key={c.campaign_id}
              type="button"
              aria-pressed={c.campaign_id === campaign?.campaign_id}
              onClick={() => onSelectCampaign(c.campaign_id)}
              className="rounded-md border border-line-strong bg-raised px-2.5 py-1 font-mono text-xs aria-pressed:border-link"
            >
              {c.campaign_id}
            </button>
          ))}
        </div>
      )}

      {campaign ? (
        <CampaignHeader campaign={campaign} onOpenActor={onOpenActor} />
      ) : (
        <NoCampaign analysis={analysis} hasLinks={edges.length > 0} />
      )}

      {edges.length > 0 && (
        <Panel title={campaign ? `Correlation links on ${campaign.target}` : "Correlation links so far"}>
          <div className="grid items-center gap-3 md:grid-cols-[minmax(0,400px)_1fr]">
            <CorrelationGraph ips={ips} edges={graphEdges} levels={levels} label={graphLabel("Correlation graph", ips, graphEdges)} />
            <ul className="space-y-1.5 text-xs text-ink-2">
              <li className="flex items-center gap-2"><span className="h-0.5 w-6 bg-link" />Sets the campaign's confidence</li>
              <li className="flex items-center gap-2"><span className="w-6 border-t-[1.5px] border-dashed border-link" />Strong link, not needed to connect the group</li>
              <li className="flex items-center gap-2"><span className="w-6 border-t-[1.5px] border-dotted border-line-strong" />Below the threshold of {threshold}: does not group actors</li>
            </ul>
          </div>
        </Panel>
      )}

      {strong.length > 0 && (
        <Panel title="Evidence for each link" aside={`At or above ${threshold}`}>
          <EdgeList edges={strong} findings={findings} onOpenFinding={onOpenFinding} />
        </Panel>
      )}

      {weak.length > 0 && (
        <Panel title="Links below the threshold" aside={`Under ${threshold}, so these links do not group actors`}>
          <EdgeList edges={weak} findings={findings} onOpenFinding={onOpenFinding} />
        </Panel>
      )}

      {campaign && (
        <Panel title="Findings that form the campaign">
          <ol>
            {campaign.finding_ids.map((id) => {
              const finding = findings.get(id)!;
              return (
                <li key={id} className="flex flex-wrap items-center gap-x-3 border-t border-line py-1.5 text-sm first:border-t-0">
                  <span className="w-16 text-ink-2">{formatClock(finding.timestamp)}</span>
                  <span className="w-14 text-xs" style={{ color: SEVERITY_COLOR[finding.severity] }}>
                    {SEVERITY_LABEL[finding.severity]}
                  </span>
                  <FindingButton findingId={id} onOpen={onOpenFinding} className="min-w-0 flex-1">
                    <span className="text-ink-2">{finding.rule_id}</span> {finding.title}
                  </FindingButton>
                  <span className="font-mono text-[13px] text-ink-2">{finding.source_ip}</span>
                </li>
              );
            })}
          </ol>
        </Panel>
      )}
    </div>
  );
}

function CampaignHeader({ campaign, onOpenActor }: { campaign: Campaign; onOpenActor: (ip: string) => void }) {
  return (
    <section aria-label={`Campaign ${campaign.campaign_id}`} className="rounded-lg border border-line bg-panel p-3">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="font-mono text-base">{campaign.campaign_id}</h2>
        <span className="text-sm text-link">Confidence {confidenceText(campaign.confidence_score, campaign.confidence_level)}</span>
      </div>
      <p className="mt-1 max-w-3xl text-sm text-ink-2">{campaign.confidence_reason}</p>
      <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 text-sm">
        <dt className="text-ink-2">Target</dt>
        <dd>{campaign.target}</dd>
        <dt className="text-ink-2">Members</dt>
        <dd className="flex flex-wrap gap-x-3">
          {campaign.actor_ips.map((ip) => (
            <button key={ip} type="button" onClick={() => onOpenActor(ip)} className="font-mono text-[13px] hover:underline">
              {ip}
            </button>
          ))}
        </dd>
        <dt className="text-ink-2">Activity</dt>
        <dd>
          {formatClock(campaign.first_seen)}–{formatClock(campaign.last_seen)} UTC, formed at {formatClock(campaign.formed_at)} UTC
        </dd>
      </dl>
    </section>
  );
}

function EdgeList({ edges, findings, onOpenFinding }: { edges: CorrelationEdge[]; findings: Map<string, Finding>; onOpenFinding: (id: string) => void }) {
  return (
    <ul>
      {edges.map((edge) => {
        const linked = [findings.get(edge.finding_id_a)!, findings.get(edge.finding_id_b)!];
        return (
          <li key={`${edge.ip_a}|${edge.ip_b}`} aria-label={`Link ${edge.ip_a} to ${edge.ip_b}`} className="border-t border-line py-2 first:border-t-0">
            <div className="flex flex-wrap items-baseline gap-x-3">
              <span className="font-mono text-[13px]">
                {edge.ip_a} ↔ {edge.ip_b}
              </span>
              <span className="text-sm">
                {edge.score}
                {edge.raw_score !== edge.score && <span className="text-ink-2"> ({edge.raw_score} before the cap of 100)</span>}
              </span>
              <span className="text-xs text-ink-2">{edge.confidence_level.toLowerCase()}</span>
            </div>
            <ul className="mt-1 space-y-0.5 text-sm">
              {edge.evidence.map((item) => (
                <li key={item.evidence_type} className="grid grid-cols-[150px_1fr] gap-x-2 max-sm:grid-cols-1">
                  <span className="text-ink-2">
                    {EVIDENCE_LABEL[item.evidence_type]} +{item.weight}
                  </span>
                  <span className="min-w-0 break-words">{item.description}</span>
                </li>
              ))}
            </ul>
            <p className="mt-1 flex flex-wrap gap-x-3 text-xs text-ink-2">
              Linked findings:
              {linked.map((f) => (
                <FindingButton key={f.finding_id} findingId={f.finding_id} onOpen={onOpenFinding} className="text-ink">
                  {f.rule_id} from <span className="font-mono">{f.source_ip}</span>
                </FindingButton>
              ))}
            </p>
          </li>
        );
      })}
    </ul>
  );
}

function NoCampaign({ analysis, hasLinks }: { analysis: AnalysisOutput; hasLinks: boolean }) {
  const upcoming = analysis.campaigns[0];
  const threshold = analysis.metadata.configuration.correlation.campaign_threshold;
  let text: string;
  if (upcoming) text = `No campaign yet. One forms at ${formatClock(upcoming.formed_at)} UTC.`;
  else {
    const strongest = Math.max(0, ...analysis.correlation_edges.map((e) => e.score));
    text =
      `No campaign. No pair of actors reached the correlation threshold of ${threshold}` +
      (analysis.correlation_edges.length > 0 ? `; the strongest link scored ${strongest}.` : ".");
  }
  return (
    <div role="status" className="rounded-lg border border-line bg-panel p-3 text-sm">
      <p>{text}</p>
      {!hasLinks && <p className="mt-1 text-ink-2">No correlation links so far.</p>}
    </div>
  );
}

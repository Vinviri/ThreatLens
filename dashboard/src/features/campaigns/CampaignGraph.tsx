// A campaign's own members and strong edges (used in the Overview).

import type { Campaign, RiskLevel } from "../../utils/analysisTypes";
import { CorrelationGraph, graphLabel, type GraphEdge } from "./CorrelationGraph";

export function campaignEdges(campaign: Campaign): GraphEdge[] {
  const spanning = new Set(campaign.spanning_edges.map((e) => `${e.ip_a}|${e.ip_b}`));
  return campaign.edges.map((e) => ({
    ip_a: e.ip_a,
    ip_b: e.ip_b,
    score: e.score,
    kind: spanning.has(`${e.ip_a}|${e.ip_b}`) ? "spanning" : "strong",
  }));
}

export function CampaignGraph({ campaign, levels }: { campaign: Campaign; levels: Map<string, RiskLevel> }) {
  const edges = campaignEdges(campaign);
  return (
    <CorrelationGraph
      ips={campaign.actor_ips}
      edges={edges}
      levels={levels}
      label={graphLabel("Campaign graph", campaign.actor_ips, edges)}
    />
  );
}

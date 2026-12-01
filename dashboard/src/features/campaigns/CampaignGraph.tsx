// Campaign members on a circle, linked by their correlation edges. Spanning-tree edges
// (the ones that set the confidence) are solid; other strong edges are dashed.

import type { Campaign, RiskLevel } from "../../utils/analysisTypes";
import { SEVERITY_COLOR } from "../../utils/severity";

const WIDTH = 320;
const HEIGHT = 160;
const CENTER_X = WIDTH / 2;
const CENTER_Y = 84;
const RADIUS = 56;

interface CampaignGraphProps {
  campaign: Campaign;
  /** Each member's risk level as of replay time, for the node ring colour. */
  levels: Map<string, RiskLevel>;
}

function positions(ips: string[]): Map<string, { x: number; y: number }> {
  if (ips.length === 2) {
    return new Map([
      [ips[0]!, { x: CENTER_X - RADIUS, y: CENTER_Y }],
      [ips[1]!, { x: CENTER_X + RADIUS, y: CENTER_Y }],
    ]);
  }
  return new Map(
    ips.map((ip, i) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / ips.length;
      return [ip, { x: CENTER_X + RADIUS * Math.cos(angle), y: CENTER_Y + RADIUS * Math.sin(angle) }];
    }),
  );
}

export function CampaignGraph({ campaign, levels }: CampaignGraphProps) {
  const place = positions(campaign.actor_ips);
  const spanning = new Set(campaign.spanning_edges.map((e) => `${e.ip_a}|${e.ip_b}`));
  const label =
    `Campaign graph of ${campaign.actor_ips.join(", ")}. ` +
    campaign.edges.map((e) => `${e.ip_a} to ${e.ip_b} scores ${e.score}`).join("; ") + ".";

  return (
    <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="w-full max-w-[360px]" role="img" aria-label={label}>
      {campaign.edges.map((edge) => {
        const a = place.get(edge.ip_a)!;
        const b = place.get(edge.ip_b)!;
        const solid = spanning.has(`${edge.ip_a}|${edge.ip_b}`);
        const mx = (a.x + b.x) / 2;
        const my = (a.y + b.y) / 2;
        return (
          <g key={`${edge.ip_a}|${edge.ip_b}`}>
            <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="var(--color-link)" strokeWidth={1.5} strokeDasharray={solid ? undefined : "4 3"} />
            <rect x={mx - 11} y={my - 8} width={22} height={15} rx={3} fill="var(--color-panel)" />
            <text x={mx} y={my + 4} textAnchor="middle" fontSize={11} fill="#c9c2f6">
              {edge.score}
            </text>
          </g>
        );
      })}
      {campaign.actor_ips.map((ip) => {
        const { x, y } = place.get(ip)!;
        const anchor = x < CENTER_X - 5 ? "end" : x > CENTER_X + 5 ? "start" : "middle";
        const dx = anchor === "end" ? -11 : anchor === "start" ? 11 : 0;
        const dy = anchor === "middle" ? (y < CENTER_Y ? -12 : 20) : 4;
        return (
          <g key={ip}>
            <circle cx={x} cy={y} r={6} fill="var(--color-panel)" stroke={SEVERITY_COLOR[levels.get(ip) ?? "LOW"]} strokeWidth={2} />
            <text x={x + dx} y={y + dy} textAnchor={anchor} fontSize={11} fontFamily="var(--font-mono)" fill="var(--color-ink)">
              {ip}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

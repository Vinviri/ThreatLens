// Actors on a circle, joined by their correlation edges:
//   spanning — solid violet: the links that set a campaign's confidence;
//   strong   — dashed violet: at or above the threshold, but not needed to connect the group;
//   weak     — dashed grey: below the threshold, so the link does not group actors.

import type { RiskLevel } from "../../utils/analysisTypes";
import { SEVERITY_COLOR } from "../../utils/severity";

export type EdgeKind = "spanning" | "strong" | "weak";

export interface GraphEdge {
  ip_a: string;
  ip_b: string;
  score: number;
  kind: EdgeKind;
}

const WIDTH = 360;
const HEIGHT = 200;
const CENTER_X = WIDTH / 2;
const CENTER_Y = 104;
const RADIUS = 64;

const EDGE_STYLE: Record<EdgeKind, { stroke: string; width: number; dash?: string; label: string }> = {
  spanning: { stroke: "var(--color-link)", width: 2, label: "#c9c2f6" },
  strong: { stroke: "var(--color-link)", width: 1.5, dash: "5 3", label: "#c9c2f6" },
  weak: { stroke: "var(--color-line-strong)", width: 1.5, dash: "2 4", label: "var(--color-ink-2)" },
};

export const EDGE_KIND_TEXT: Record<EdgeKind, string> = {
  spanning: "sets the confidence",
  strong: "strong link",
  weak: "below the threshold",
};

function positions(ips: string[]): Map<string, { x: number; y: number }> {
  if (ips.length === 1) return new Map([[ips[0]!, { x: CENTER_X, y: CENTER_Y }]]);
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

interface CorrelationGraphProps {
  ips: string[];
  edges: GraphEdge[];
  /** Each actor's risk level as of replay time, for the node ring colour. */
  levels: Map<string, RiskLevel>;
  label: string;
}

// Where along an edge to put its score label: the middle, unless another label is already
// there (crossing diagonals share a midpoint), then progressively further from it.
const LABEL_POSITIONS = [0.5, 0.32, 0.68, 0.22, 0.78];
const LABEL_CLEARANCE = 18;

function labelPoints(edges: GraphEdge[], place: Map<string, { x: number; y: number }>): Map<GraphEdge, { x: number; y: number }> {
  const placed: { x: number; y: number }[] = [];
  const points = new Map<GraphEdge, { x: number; y: number }>();
  for (const edge of edges) {
    const a = place.get(edge.ip_a);
    const b = place.get(edge.ip_b);
    if (!a || !b) continue;
    const candidates = LABEL_POSITIONS.map((f) => ({ x: a.x + (b.x - a.x) * f, y: a.y + (b.y - a.y) * f }));
    const point = candidates.find((c) => placed.every((p) => Math.hypot(p.x - c.x, p.y - c.y) >= LABEL_CLEARANCE)) ?? candidates[0]!;
    placed.push(point);
    points.set(edge, point);
  }
  return points;
}

export function CorrelationGraph({ ips, edges, levels, label }: CorrelationGraphProps) {
  const place = positions(ips);
  // Weak edges first, so strong links are drawn on top; strong labels claim the middle first.
  const ordered = [...edges].sort((a, b) => Number(a.kind !== "weak") - Number(b.kind !== "weak"));
  const labels = labelPoints([...ordered].reverse(), place);

  return (
    <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="w-full max-w-[400px]" role="img" aria-label={label}>
      {ordered.map((edge) => {
        const a = place.get(edge.ip_a);
        const b = place.get(edge.ip_b);
        const point = labels.get(edge);
        if (!a || !b || !point) return null;
        const style = EDGE_STYLE[edge.kind];
        const { x: mx, y: my } = point;
        return (
          <g key={`${edge.ip_a}|${edge.ip_b}`}>
            <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={style.stroke} strokeWidth={style.width} strokeDasharray={style.dash} />
            <rect x={mx - 11} y={my - 8} width={22} height={15} rx={3} fill="var(--color-panel)" />
            <text x={mx} y={my + 4} textAnchor="middle" fontSize={11} fill={style.label}>
              {edge.score}
            </text>
          </g>
        );
      })}
      {ips.map((ip) => {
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

export function graphLabel(title: string, ips: string[], edges: GraphEdge[]): string {
  const links = edges.map((e) => `${e.ip_a} to ${e.ip_b} ${e.score}, ${EDGE_KIND_TEXT[e.kind]}`).join("; ");
  return `${title} of ${ips.join(", ")}.${links ? ` ${links}.` : ""}`;
}

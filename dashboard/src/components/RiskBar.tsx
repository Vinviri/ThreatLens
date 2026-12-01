import type { RiskLevel } from "../utils/analysisTypes";
import { SEVERITY_COLOR } from "../utils/severity";

const SCALE_MAX = 100;
const VIEW_WIDTH = 100;

interface RiskBarProps {
  score: number;
  level: RiskLevel;
  /** Minimum score of each level above 0 (from the exported configuration), drawn as marks. */
  marks: number[];
  /** Tailwind width classes; the bar stretches to fit them. */
  className?: string;
}

/** Risk score as a bar on a 0–100 scale; scores above 100 fill the bar. */
export function RiskBar({ score, level, marks, className = "w-24" }: RiskBarProps) {
  const fill = (Math.min(score, SCALE_MAX) / SCALE_MAX) * VIEW_WIDTH;
  return (
    <svg aria-hidden viewBox={`0 0 ${VIEW_WIDTH} 8`} preserveAspectRatio="none" className={`h-2 shrink-0 ${className}`}>
      <rect width={VIEW_WIDTH} height={8} rx={2} fill="var(--color-line)" />
      {fill > 0 && <rect width={fill} height={8} rx={2} fill={SEVERITY_COLOR[level]} />}
      {marks.map((mark) => (
        <line
          key={mark}
          x1={(mark / SCALE_MAX) * VIEW_WIDTH}
          x2={(mark / SCALE_MAX) * VIEW_WIDTH}
          y1={0}
          y2={8}
          stroke="var(--color-ground)"
          vectorEffect="non-scaling-stroke"
        />
      ))}
    </svg>
  );
}

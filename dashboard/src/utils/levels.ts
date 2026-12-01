import type { AnalysisOutput, ConfidenceLevel } from "./analysisTypes";

/** Minimum scores of the risk levels above 0, for the marks on a risk bar. */
export function riskMarks(analysis: AnalysisOutput): number[] {
  return Object.values(analysis.metadata.configuration.risk.levels)
    .filter((minimum) => minimum > 0)
    .sort((a, b) => a - b);
}

const CONFIDENCE_WORD: Record<ConfidenceLevel, string> = {
  WEAK: "weak",
  POSSIBLE: "possible",
  STRONG: "strong",
  HIGH: "high",
};

/** "70, strong". */
export function confidenceText(score: number, level: ConfidenceLevel): string {
  return `${score}, ${CONFIDENCE_WORD[level]}`;
}

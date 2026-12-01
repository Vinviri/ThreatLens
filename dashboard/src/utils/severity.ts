import type { RiskLevel, Severity } from "./analysisTypes";

/** One severity scale everywhere (design §3): CSS colour for SVG, label for text. */
export const SEVERITY_COLOR: Record<Severity, string> = {
  LOW: "var(--color-low)",
  MEDIUM: "var(--color-medium)",
  HIGH: "var(--color-high)",
  CRITICAL: "var(--color-critical)",
};

export const SEVERITY_LABEL: Record<Severity | RiskLevel, string> = {
  LOW: "Low",
  MEDIUM: "Medium",
  HIGH: "High",
  CRITICAL: "Critical",
};

export const SEVERITIES: Severity[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SCENARIO_3, at, cloneScenario3, renderWithReplay } from "../../testUtils";
import type { AnalysisOutput } from "../../utils/analysisTypes";
import { InvestigationDrawer } from "./InvestigationDrawer";

const findingOf = (analysis: AnalysisOutput, ip: string, rule: string) =>
  analysis.findings.find((f) => f.source_ip === ip && f.rule_id === rule)!;
const SQLI = findingOf(SCENARIO_3, "192.0.2.80", "TL-003");

function renderDrawer(findingId: string, options: { analysis?: AnalysisOutput; time?: number } = {}) {
  const onClose = vi.fn();
  const onOpenActor = vi.fn();
  const view = renderWithReplay(
    <InvestigationDrawer analysis={options.analysis ?? SCENARIO_3} findingId={findingId} onClose={onClose} onOpenActor={onOpenActor} />,
    options,
  );
  return { onClose, onOpenActor, ...view };
}

describe("InvestigationDrawer", () => {
  it("summarises the finding and takes focus", () => {
    renderDrawer(SQLI.finding_id);
    const dialog = screen.getByRole("dialog", { name: "SQL injection pattern in request" });
    expect(dialog).toHaveFocus();
    expect(within(dialog).getByText(SQLI.finding_id)).toBeInTheDocument();
    for (const badge of ["High, alert by severity", "TL-003", "TA0001 / T1190", "+30 risk", "Detected 07:08:20 UTC"]) {
      expect(within(dialog).getByText(badge)).toBeInTheDocument();
    }
    expect(within(dialog).getByText(SQLI.detection_reason)).toBeInTheDocument();
    // Three requests matched three different SQL injection patterns.
    expect(within(dialog).getAllByText(/^decoded_target regex/)).toHaveLength(SQLI.matched_conditions.length);
    expect(SQLI.matched_conditions).toHaveLength(3);
  });

  it("shows every evidence line with its source and hash", () => {
    renderDrawer(SQLI.finding_id);
    const evidence = screen.getByRole("region", { name: "Evidence (3 log lines)" });
    for (const item of SQLI.evidence) {
      expect(within(evidence).getByText(item.raw_log)).toBeInTheDocument();
      expect(within(evidence).getByText(`SHA-256 ${item.raw_sha256}`)).toBeInTheDocument();
      expect(within(evidence).getByText(new RegExp(`^access\\.log, line ${item.line_number},`))).toBeInTheDocument();
    }
  });

  it("keeps the rule YAML snapshot behind a disclosure, with its hash", () => {
    const { container } = renderDrawer(SQLI.finding_id);
    const rule = screen.getByRole("region", { name: "Rule snapshot" });
    expect(within(rule).getByText(`SHA-256 ${SQLI.rule_sha256}`)).toBeInTheDocument();
    const details = container.querySelector("details")!;
    expect(details.open).toBe(false);
    expect(details.querySelector("pre")!.textContent).toBe(SQLI.matched_rule_yaml);
  });

  it("closes with the button or Escape and opens the actor", () => {
    const { onClose, onOpenActor } = renderDrawer(SQLI.finding_id);
    fireEvent.click(screen.getByRole("button", { name: "Close investigation" }));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByRole("button", { name: "192.0.2.80" }));
    expect(onOpenActor).toHaveBeenCalledWith("192.0.2.80");
  });

  it("says when the finding is detected after the replay time", () => {
    renderDrawer(SQLI.finding_id, { time: at("07:05:00") });
    expect(screen.getByText(/Detected at 07:08:20 UTC, after the current replay time \(07:05:00 UTC\)/)).toBeInTheDocument();
  });

  it("explains a finding left out of the score by the window cap", () => {
    const analysis = cloneScenario3();
    findingOf(analysis, "192.0.2.80", "TL-003").score_contribution = 0;
    renderDrawer(SQLI.finding_id, { analysis });
    expect(screen.getByText("0 risk (window cap reached)")).toBeInTheDocument();
  });

  it("shows the note for a rule without an ATT&CK technique", () => {
    const tool = findingOf(SCENARIO_3, "192.0.2.80", "TL-004");
    renderDrawer(tool.finding_id);
    expect(screen.getByText("No ATT&CK technique")).toBeInTheDocument();
    expect(screen.getByText(tool.mitre_note!)).toBeInTheDocument();
    expect(screen.getByText("Medium, observed")).toBeInTheDocument();
  });

  it("renders hostile log and rule text as text, never as HTML", () => {
    const analysis = cloneScenario3();
    const finding = findingOf(analysis, "192.0.2.80", "TL-003");
    finding.evidence[0]!.raw_log = '203.0.113.9 - - "GET /<script>alert(1)</script> HTTP/1.1"';
    finding.matched_rule_yaml = 'id: TL-003\ntitle: <img src=x onerror="alert(1)">\n';
    finding.detection_reason = "<b>bold?</b>";
    const { container } = renderDrawer(finding.finding_id, { analysis });
    expect(screen.getByText('203.0.113.9 - - "GET /<script>alert(1)</script> HTTP/1.1"')).toBeInTheDocument();
    expect(screen.getByText("<b>bold?</b>")).toBeInTheDocument();
    expect(container.querySelector("details pre")!.textContent).toContain('<img src=x onerror="alert(1)">');
    expect(container.querySelector("script, img, b")).toBeNull();
  });

  it("handles a finding that is not in the scenario", () => {
    renderDrawer("fnd-0000000000000000");
    expect(screen.getByRole("dialog", { name: "Finding not found" })).toHaveTextContent("This finding is not part of Coordinated attack.");
  });
});

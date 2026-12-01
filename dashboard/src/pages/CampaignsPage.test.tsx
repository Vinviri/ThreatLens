import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SCENARIO_3, at, cloneScenario3, renderWithReplay } from "../testUtils";
import type { AnalysisOutput } from "../utils/analysisTypes";
import { CampaignsPage } from "./CampaignsPage";

const CAMPAIGN = SCENARIO_3.campaigns[0]!;
const findingOf = (ip: string, rule: string) => SCENARIO_3.findings.find((f) => f.source_ip === ip && f.rule_id === rule)!;

function renderCampaigns(options: { analysis?: AnalysisOutput; time?: number } = {}) {
  const handlers = { onSelectCampaign: vi.fn(), onOpenActor: vi.fn(), onOpenFinding: vi.fn() };
  renderWithReplay(<CampaignsPage analysis={options.analysis ?? SCENARIO_3} selectedCampaignId={null} {...handlers} />, options);
  return handlers;
}

describe("CampaignsPage at the end of the replay", () => {
  it("shows the campaign, its confidence, members and reason", () => {
    const { onOpenActor } = renderCampaigns();
    const header = screen.getByRole("region", { name: `Campaign ${CAMPAIGN.campaign_id}` });
    expect(within(header).getByText("Confidence 70, strong")).toBeInTheDocument();
    expect(within(header).getByText(/Weakest link needed to connect all 3 actors/)).toBeInTheDocument();
    fireEvent.click(within(header).getByRole("button", { name: "203.0.113.70" }));
    expect(onOpenActor).toHaveBeenCalledWith("203.0.113.70");
  });

  it("draws the unrelated scanner with links below the threshold", () => {
    renderCampaigns();
    const graph = screen.getByRole("img", { name: /^Correlation graph/ });
    expect(graph.getAttribute("aria-label")).toContain("192.0.2.80 to 192.0.2.99 35, below the threshold");
    expect(graph.getAttribute("aria-label")).toContain("192.0.2.80 to 203.0.113.70 75, sets the confidence");
    expect(graph.getAttribute("aria-label")).toContain("198.51.100.90 to 203.0.113.70 70, strong link");

    const weak = within(screen.getByRole("region", { name: "Links below the threshold" })).getAllByRole("listitem", { name: /^Link/ });
    expect(weak).toHaveLength(3);
    weak.forEach((item) => expect(item).toHaveAccessibleName(/192\.0\.2\.99/));
  });

  it("explains every strong link and opens its findings", () => {
    const { onOpenFinding } = renderCampaigns();
    const links = screen.getByRole("region", { name: "Evidence for each link" });
    const payloadLink = within(links).getByRole("listitem", { name: "Link 192.0.2.80 to 203.0.113.70" });
    expect(payloadLink).toHaveTextContent("Identical payload +40");
    expect(payloadLink).toHaveTextContent("Same target +20");
    fireEvent.click(within(payloadLink).getByRole("button", { name: "TL-003 from 192.0.2.80" }));
    expect(onOpenFinding).toHaveBeenCalledWith(findingOf("192.0.2.80", "TL-003").finding_id);
  });

  it("lists the findings that form the campaign in time order", () => {
    const { onOpenFinding } = renderCampaigns();
    const rows = within(screen.getByRole("region", { name: "Findings that form the campaign" })).getAllByRole("listitem");
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining("07:00:00"),
      expect.stringContaining("07:02:00"),
      expect.stringContaining("07:06:00"),
      expect.stringContaining("07:08:20"),
    ]);
    fireEvent.click(within(rows[2]!).getByRole("button"));
    expect(onOpenFinding).toHaveBeenCalledWith(findingOf("198.51.100.90", "TL-002").finding_id);
  });
});

describe("CampaignsPage during the replay", () => {
  it("says when the campaign will form before any link exists", () => {
    renderCampaigns({ time: at("07:05:00") });
    expect(screen.getByRole("status")).toHaveTextContent("No campaign yet. One forms at 07:08:20 UTC.No correlation links so far.");
  });

  it("shows the campaign but not the scanner's links before the scanner arrives", () => {
    renderCampaigns({ time: at("07:09:00") });
    expect(screen.getByRole("region", { name: `Campaign ${CAMPAIGN.campaign_id}` })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Links below the threshold" })).not.toBeInTheDocument();
  });
});

describe("CampaignsPage without a campaign", () => {
  it("explains why and still shows the weak links", () => {
    const analysis = cloneScenario3();
    analysis.campaigns = [];
    analysis.correlation_edges = analysis.correlation_edges.filter((e) => e.score < 60);
    renderCampaigns({ analysis });
    expect(screen.getByRole("status")).toHaveTextContent(
      "No campaign. No pair of actors reached the correlation threshold of 60; the strongest link scored 35.",
    );
    expect(screen.getByRole("region", { name: "Links below the threshold" })).toBeInTheDocument();
  });
});

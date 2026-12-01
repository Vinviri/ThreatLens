import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SCENARIO_3, at, cloneScenario3, renderWithReplay } from "../testUtils";
import { OverviewPage } from "./OverviewPage";

function renderOverview(options: Parameters<typeof renderWithReplay>[1] = {}) {
  const onOpenActor = vi.fn();
  const onOpenCampaign = vi.fn();
  const onOpenFinding = vi.fn();
  renderWithReplay(
    <OverviewPage analysis={options.analysis ?? SCENARIO_3} onOpenActor={onOpenActor} onOpenCampaign={onOpenCampaign} onOpenFinding={onOpenFinding} />,
    options,
  );
  return { onOpenActor, onOpenCampaign, onOpenFinding };
}

const statValue = (label: string) => screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;

describe("OverviewPage at the end of the replay", () => {
  it("shows the engine totals", () => {
    renderOverview();
    expect(["Events", "Findings", "Alerts", "Actors", "Campaigns"].map(statValue)).toEqual(["85", "8", "3", "10", "1"]);
  });

  it("ranks actors by risk, then numerically by IP", () => {
    renderOverview();
    const panel = screen.getByRole("region", { name: "Actors by risk" });
    const ips = within(panel).getAllByRole("button").map((b) => b.textContent);
    expect(ips).toEqual(["203.0.113.70", "192.0.2.80", "192.0.2.99", "198.51.100.90"]);
    expect(within(panel).getByText("6 more actors observed with no findings")).toBeInTheDocument();
  });

  it("shows the campaign with its confidence and reason", () => {
    const { onOpenCampaign } = renderOverview();
    const panel = screen.getByRole("region", { name: "Campaign" });
    expect(within(panel).getByText("70, strong")).toBeInTheDocument();
    expect(within(panel).getByRole("img", { name: /192\.0\.2\.80, 198\.51\.100\.90, 203\.0\.113\.70/ })).toBeInTheDocument();
    expect(within(panel).getByText(/Weakest link needed to connect all 3 actors/)).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: /Open campaign/ }));
    expect(onOpenCampaign).toHaveBeenCalledWith(SCENARIO_3.campaigns[0]!.campaign_id);
  });

  it("lists detections newest first and opens the actor", () => {
    const { onOpenActor } = renderOverview();
    const rows = within(screen.getByRole("region", { name: "Detections" })).getAllByRole("listitem");
    expect(rows).toHaveLength(8);
    expect(rows[0]).toHaveTextContent("07:11:15");
    expect(rows[0]).toHaveTextContent("TL-001 Sensitive endpoint reconnaissance");
    expect(rows[rows.length - 1]).toHaveTextContent("07:00:00");
    fireEvent.click(within(rows[0]!).getByRole("button", { name: "192.0.2.99" }));
    expect(onOpenActor).toHaveBeenCalledWith("192.0.2.99");
  });

  it("opens a detection in the investigation drawer", () => {
    const { onOpenFinding } = renderOverview();
    const rows = within(screen.getByRole("region", { name: "Detections" })).getAllByRole("listitem");
    fireEvent.click(within(rows[0]!).getByRole("button", { name: "TL-001 Sensitive endpoint reconnaissance" }));
    const scanner = SCENARIO_3.findings.find((f) => f.source_ip === "192.0.2.99" && f.rule_id === "TL-001")!;
    expect(onOpenFinding).toHaveBeenCalledWith(scanner.finding_id);
  });
});

describe("OverviewPage during the replay", () => {
  it("shows only what is known at 07:05 and announces the coming campaign", () => {
    renderOverview({ time: at("07:05:00") });
    expect(statValue("Findings")).toBe("3");
    expect(statValue("Campaigns")).toBe("0");
    expect(screen.getByText("No campaign yet. One forms at 07:08:20 UTC.")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Detections" })).getAllByRole("listitem")).toHaveLength(3);
  });

  it("is empty but explicit before the first event", () => {
    renderOverview({ time: at("06:00:00") });
    expect(statValue("Events")).toBe("0");
    expect(screen.getByText("No actor has findings yet.")).toBeInTheDocument();
    expect(screen.getByText("No detections yet.")).toBeInTheDocument();
  });
});

describe("OverviewPage without a campaign", () => {
  it("explains why no campaign formed", () => {
    const analysis = cloneScenario3();
    analysis.campaigns = [];
    analysis.correlation_edges = analysis.correlation_edges.filter((edge) => edge.score < 60);
    renderOverview({ analysis });
    expect(screen.getByText("No campaign. No pair of actors reached the correlation threshold of 60; the strongest link scored 35.")).toBeInTheDocument();
  });
});

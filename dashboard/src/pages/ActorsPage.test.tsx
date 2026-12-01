import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SCENARIO_3, at, cloneScenario3, renderWithReplay } from "../testUtils";
import type { AnalysisOutput } from "../utils/analysisTypes";
import { ActorsPage } from "./ActorsPage";

function renderActors(selectedIp: string | null, options: { analysis?: AnalysisOutput; time?: number } = {}) {
  const onSelectActor = vi.fn();
  const onOpenCampaign = vi.fn();
  const onOpenFinding = vi.fn();
  const view = renderWithReplay(
    <ActorsPage
      analysis={options.analysis ?? SCENARIO_3}
      selectedIp={selectedIp}
      onSelectActor={onSelectActor}
      onOpenCampaign={onOpenCampaign}
      onOpenFinding={onOpenFinding}
    />,
    options,
  );
  return { onSelectActor, onOpenCampaign, onOpenFinding, ...view };
}

describe("ActorsPage", () => {
  it("selects the riskiest actor by default and explains its score", () => {
    renderActors(null);
    expect(screen.getByRole("button", { current: true })).toHaveTextContent("203.0.113.70");
    const detail = screen.getByRole("region", { name: "Actor 203.0.113.70" });
    expect(within(detail).getByText("High risk")).toBeInTheDocument();
    expect(within(detail).getByText("TA0043 / T1595")).toBeInTheDocument();
    expect(within(detail).getByText("TA0001 / T1190")).toBeInTheDocument();
    expect(within(detail).getByText("TL-004: no technique")).toBeInTheDocument();

    const rows = within(within(detail).getByRole("table")).getAllByRole("row").map((row) => row.textContent);
    expect(rows).toEqual(["RulePointsCountedCappedSubtotal", "TL-0015105", "TL-003301030", "TL-004101010", "Risk score45"]);
  });

  it("links the actor to its campaign", () => {
    const { onOpenCampaign } = renderActors("203.0.113.70");
    const id = SCENARIO_3.campaigns[0]!.campaign_id;
    fireEvent.click(screen.getByRole("button", { name: id }));
    expect(onOpenCampaign).toHaveBeenCalledWith(id);
  });

  it("selects another actor from the list", () => {
    const { onSelectActor } = renderActors("203.0.113.70");
    fireEvent.click(screen.getByRole("button", { name: /198\.51\.100\.90/ }));
    expect(onSelectActor).toHaveBeenCalledWith("198.51.100.90");
  });

  it("shows the timeline only up to replay time", () => {
    renderActors("198.51.100.90", { time: at("07:06:00") });
    const timeline = within(screen.getByRole("region", { name: "Timeline" })).getAllByRole("listitem");
    expect(timeline.at(-1)).toHaveTextContent("07:06:00TL-002 SSH brute force (HIGH, ALERT)");
    expect(screen.queryByText("auth_success for user webadmin")).not.toBeInTheDocument();
  });

  it("opens a finding from the timeline", () => {
    const { onOpenFinding } = renderActors("198.51.100.90");
    fireEvent.click(screen.getByRole("button", { name: "TL-002 SSH brute force (HIGH, ALERT)" }));
    const brute = SCENARIO_3.findings.find((f) => f.rule_id === "TL-002")!;
    expect(onOpenFinding).toHaveBeenCalledWith(brute.finding_id);
  });

  it("explains an actor that has not appeared yet and can jump to it", () => {
    renderActors("192.0.2.99", { time: at("07:05:00") });
    expect(screen.getByRole("status")).toHaveTextContent("192.0.2.99 first appears at 07:11:00 UTC.");
    fireEvent.click(screen.getByRole("button", { name: "Jump to first activity" }));
    expect(screen.getByRole("region", { name: "Actor 192.0.2.99" })).toBeInTheDocument();
  });

  it("says when an actor is not in the scenario at all", () => {
    renderActors("203.0.113.250");
    expect(screen.getByRole("status")).toHaveTextContent("No actor 203.0.113.250 in Coordinated attack.");
  });

  it("renders hostile text from the logs as text", () => {
    const analysis = cloneScenario3();
    const actor = analysis.actors.find((a) => a.source_ip === "203.0.113.70")!;
    actor.timeline[0]!.summary = '<img src=x onerror="alert(1)"> GET /admin -> 404';
    const { container } = renderActors("203.0.113.70", { analysis });
    expect(screen.getByText('<img src=x onerror="alert(1)"> GET /admin -> 404')).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });
});

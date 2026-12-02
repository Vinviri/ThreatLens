import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import indexFixture from "./fixtures/index.json";
import scenarioFixture from "./fixtures/scenario_3_coordinated_attack.json";

/** The value shown under a total in the Overview stat strip. */
const statValue = (label: string) => screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;
const overviewLoaded = () => screen.findByText("Events", { selector: "dt" });

/** Serves the committed fixtures; any other data file is a 404, like a missing export. */
function fixtureFetch(overrides: Record<string, () => Response> = {}): typeof fetch {
  const files: Record<string, unknown> = {
    "./data/index.json": indexFixture,
    "./data/scenario_3_coordinated_attack.json": scenarioFixture,
  };
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (overrides[url]) return overrides[url]!();
    return url in files ? new Response(JSON.stringify(files[url])) : new Response("not found", { status: 404 });
  }) as unknown as typeof fetch;
}

describe("App shell", () => {
  it("shows the selected scenario with its ruleset and totals", async () => {
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await overviewLoaded();
    expect(["Events", "Findings", "Alerts", "Actors", "Campaigns"].map(statValue)).toEqual(["85", "8", "3", "10", "1"]);
    expect(screen.getByRole("combobox", { name: "Scenario" })).toHaveValue("scenario_3_coordinated_attack");
    expect(screen.getByText("rs-ff069d434810")).toBeInTheDocument();
    // On load the replay sits at the end: visitors keep browsing until 07:29:22.
    expect(screen.getByText("07:29:22 UTC")).toBeInTheDocument();
    expect(screen.getByText("Full scenario, 8 findings")).toBeInTheDocument();
  });

  it("keeps the replay running while switching views", async () => {
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await overviewLoaded();
    fireEvent.click(screen.getByRole("button", { name: "Reset replay" }));
    expect(statValue("Events")).toBe("0");
    expect(screen.getByText("Before the first event")).toBeInTheDocument();

    vi.useFakeTimers();
    try {
      fireEvent.click(screen.getByRole("button", { name: "Play replay" }));
      act(() => vi.advanceTimersByTime(1000)); // 10 ticks x 3 s = 30 s of scenario time
      expect(screen.getByText("07:00:29 UTC")).toBeInTheDocument();

      fireEvent.click(screen.getByRole("tab", { name: "Actors" }));
      act(() => vi.advanceTimersByTime(1000));
      expect(screen.getByText("07:00:59 UTC")).toBeInTheDocument(); // still running, not reset
      expect(screen.getByRole("region", { name: "Actor 203.0.113.70" })).toBeInTheDocument(); // the recon actor, live

      fireEvent.click(screen.getByRole("tab", { name: "Overview" }));
      fireEvent.click(screen.getByRole("button", { name: "Pause replay" }));
      act(() => vi.advanceTimersByTime(5000));
      expect(screen.getByText("07:00:59 UTC")).toBeInTheDocument(); // paused
      expect(screen.getByText(/findings? so far/)).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("jumps to a detection when its dot on the spine is clicked", async () => {
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await overviewLoaded();
    fireEvent.click(screen.getByRole("button", { name: /^TL-002 SSH brute force, High, 198\.51\.100\.90 at 07:06:00 UTC$/ }));
    expect(screen.getByText("07:06:00 UTC")).toBeInTheDocument();
    expect([statValue("Findings"), statValue("Alerts")]).toEqual(["4", "2"]);
  });

  it("opens an actor from the detections feed", async () => {
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    const feed = await screen.findByRole("region", { name: "Detections" });
    fireEvent.click(within(feed).getAllByRole("button", { name: "198.51.100.90" })[0]!);
    expect(window.location.hash).toBe("#/actors/198.51.100.90?scenario=scenario_3_coordinated_attack");
    expect(screen.getByRole("region", { name: "Actor 198.51.100.90" })).toBeInTheDocument();
  });

  it("switches views through the URL hash and the keyboard", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await user.click(await screen.findByRole("tab", { name: "Campaigns" }));
    expect(screen.getByRole("tab", { name: "Campaigns" })).toHaveAttribute("aria-selected", "true");
    expect(window.location.hash).toBe("#/campaigns?scenario=scenario_3_coordinated_attack");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("Confidence 70, strong");

    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Parse log" })).toHaveFocus();
    expect(screen.getByRole("tabpanel")).toHaveTextContent("No parse errors");
  });

  it("opens a finding in the drawer and closes it with Escape", async () => {
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    const feed = await screen.findByRole("region", { name: "Detections" });
    fireEvent.click(within(feed).getAllByRole("button", { name: "TL-002 SSH brute force" })[0]!);
    const brute = scenarioFixture.findings.find((f) => f.rule_id === "TL-002")!;
    expect(window.location.hash).toBe(`#/overview?scenario=scenario_3_coordinated_attack&finding=${brute.finding_id}`);
    expect(screen.getByRole("dialog", { name: "SSH brute force" })).toHaveTextContent("Evidence (8 log lines)");

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(window.location.hash).toBe("#/overview?scenario=scenario_3_coordinated_attack");
  });

  it("opens a shared link to a finding directly", async () => {
    const sqli = scenarioFixture.findings.find((f) => f.source_ip === "192.0.2.80" && f.rule_id === "TL-003")!;
    window.location.hash = `#/campaigns?scenario=scenario_3_coordinated_attack&finding=${sqli.finding_id}`;
    render(<App fetchFn={fixtureFetch()} />);
    expect(await screen.findByRole("dialog", { name: "SQL injection pattern in request" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Campaigns" })).toHaveAttribute("aria-selected", "true");
  });

  it("gives keyboard focus back to the control that opened the drawer", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    const feed = await screen.findByRole("region", { name: "Detections" });
    const opener = within(feed).getAllByRole("button", { name: "TL-002 SSH brute force" })[0]!;
    await user.click(opener);
    expect(screen.getByRole("dialog", { name: "SSH brute force" })).toHaveFocus();

    await user.click(screen.getByRole("button", { name: "Close investigation" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

  it("names the browser tab after the scenario", async () => {
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await overviewLoaded();
    expect(document.title).toBe("Coordinated attack · ThreatLens");
  });

  it("exports the incident report from the header and from the drawer", async () => {
    const names: string[] = [];
    URL.createObjectURL = vi.fn(() => "blob:threatlens/report");
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download);
    });
    const sqli = scenarioFixture.findings.find((f) => f.rule_id === "TL-003")!;
    window.location.hash = `#/overview?scenario=scenario_3_coordinated_attack&finding=${sqli.finding_id}`;
    render(<App fetchFn={fixtureFetch()} />);
    const drawer = await screen.findByRole("dialog");

    fireEvent.click(screen.getByRole("button", { name: "Export report" }));
    fireEvent.click(within(drawer).getByRole("button", { name: "Export incident report" }));

    expect(names).toEqual(Array(2).fill("threatlens-incident-scenario_3_coordinated_attack.md"));
    const blob = vi.mocked(URL.createObjectURL).mock.calls[0]![0] as Blob;
    expect(await blob.text()).toContain("# Incident report: Coordinated attack");
    click.mockRestore();
  });

  it("explains what to run when the data is missing", async () => {
    render(<App fetchFn={fixtureFetch({ "./data/index.json": () => new Response("nope", { status: 404 }) })} />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("python scripts/export_dashboard_data.py");
  });

  it("keeps the header when one scenario file fails to load", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await overviewLoaded();
    await user.selectOptions(screen.getByRole("combobox", { name: "Scenario" }), "scenario_1_botnet_noise");
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("scenario_1_botnet_noise.json (HTTP 404)"));
    expect(screen.getByRole("combobox", { name: "Scenario" })).toHaveValue("scenario_1_botnet_noise");
  });
});

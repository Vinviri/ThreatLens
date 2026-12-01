import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import indexFixture from "./fixtures/index.json";
import scenarioFixture from "./fixtures/scenario_3_coordinated_attack.json";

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
    expect(await screen.findByText(/85 events, 8 findings, 3 alerts, 10 actors, 1 campaign\./)).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Scenario" })).toHaveValue("scenario_3_coordinated_attack");
    expect(screen.getByText("rs-ff069d434810")).toBeInTheDocument();
    // Visitors keep browsing after the attack, until 07:29:22.
    expect(screen.getByText("2026-12-03, 07:00:00–07:29:22 UTC")).toBeInTheDocument();
  });

  it("switches views through the URL hash and the keyboard", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/overview?scenario=scenario_3_coordinated_attack";
    render(<App fetchFn={fixtureFetch()} />);
    await user.click(await screen.findByRole("tab", { name: "Campaigns" }));
    expect(screen.getByRole("tab", { name: "Campaigns" })).toHaveAttribute("aria-selected", "true");
    expect(window.location.hash).toBe("#/campaigns?scenario=scenario_3_coordinated_attack");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("1 campaign from 6 correlation edges.");

    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Parse log" })).toHaveFocus();
    expect(screen.getByRole("tabpanel")).toHaveTextContent("0 parse errors, 2 skipped lines.");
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
    await screen.findByText(/85 events/);
    await user.selectOptions(screen.getByRole("combobox", { name: "Scenario" }), "scenario_1_botnet_noise");
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("scenario_1_botnet_noise.json (HTTP 404)"));
    expect(screen.getByRole("combobox", { name: "Scenario" })).toHaveValue("scenario_1_botnet_noise");
  });
});

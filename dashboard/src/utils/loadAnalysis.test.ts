import { describe, expect, it, vi } from "vitest";
import indexFixture from "../fixtures/index.json";
import scenarioFixture from "../fixtures/scenario_3_coordinated_attack.json";
import { DataError, loadAnalysis, loadIndex, validateAnalysis, validateIndex } from "./loadAnalysis";

const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

function fakeFetch(body: unknown, status = 200): typeof fetch {
  return vi.fn(async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) as unknown as typeof fetch;
}

describe("validateIndex", () => {
  it("accepts the exported index", () => {
    const index = validateIndex(clone(indexFixture));
    expect(index.scenarios.map((s) => s.scenario_id)).toEqual([
      "scenario_1_botnet_noise",
      "scenario_2_low_and_slow",
      "scenario_3_coordinated_attack",
    ]);
  });

  it("rejects another schema version", () => {
    expect(() => validateIndex({ ...clone(indexFixture), schema_version: "2.0" })).toThrow(/schema version 2\.0/);
  });

  it("rejects a missing scenario list", () => {
    const { scenarios: _scenarios, ...rest } = clone(indexFixture);
    expect(() => validateIndex(rest)).toThrow(/scenarios/);
  });

  it("rejects file names that are not plain JSON names", () => {
    const index = clone(indexFixture);
    index.scenarios[0]!.file = "../secrets.json";
    expect(() => validateIndex(index)).toThrow(/file name/);
  });
});

describe("validateAnalysis", () => {
  it("accepts real engine output", () => {
    const analysis = validateAnalysis(clone(scenarioFixture));
    expect(analysis.metadata.scenario.scenario_id).toBe("scenario_3_coordinated_attack");
    expect(analysis.campaigns).toHaveLength(1);
  });

  it("rejects another schema version", () => {
    const data = clone(scenarioFixture);
    data.metadata.schema_version = "2.0";
    expect(() => validateAnalysis(data)).toThrow(/schema version 2\.0/);
  });

  it("names a missing top-level list", () => {
    const { actors: _actors, ...rest } = clone(scenarioFixture);
    expect(() => validateAnalysis(rest)).toThrow(/"actors"/);
  });

  it("rejects records without their identifier", () => {
    const data = clone(scenarioFixture) as unknown as { findings: Record<string, unknown>[] };
    delete data.findings[0]!.finding_id;
    expect(() => validateAnalysis(data)).toThrow(/findings\[0\]\.finding_id/);
  });

  it("rejects something that is not an object", () => {
    expect(() => validateAnalysis(["not", "a", "report"])).toThrow(DataError);
  });
});

describe("loading", () => {
  it("loads and validates a scenario file", async () => {
    const analysis = await loadAnalysis("scenario_3_coordinated_attack.json", fakeFetch(scenarioFixture));
    expect(analysis.summary.total_findings).toBe(8);
  });

  it("explains how to create missing data", async () => {
    await expect(loadIndex(fakeFetch("not found", 404))).rejects.toThrow(/export_dashboard_data\.py/);
  });

  it("reports a file that is not JSON", async () => {
    await expect(loadAnalysis("scenario_3_coordinated_attack.json", fakeFetch("<html>"))).rejects.toThrow(/not valid JSON/);
  });

  it("refuses to fetch an unsafe file name", async () => {
    const fetchSpy = fakeFetch(scenarioFixture);
    await expect(loadAnalysis("../../etc/passwd", fetchSpy)).rejects.toThrow(/file name/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

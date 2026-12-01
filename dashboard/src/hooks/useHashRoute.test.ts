import { describe, expect, it } from "vitest";
import { formatHashRoute, parseHashRoute } from "./useHashRoute";

describe("parseHashRoute", () => {
  it("defaults to the overview", () => {
    expect(parseHashRoute("")).toEqual({ view: "overview", id: null, scenario: null });
    expect(parseHashRoute("#/")).toEqual({ view: "overview", id: null, scenario: null });
  });

  it("reads view, record and scenario", () => {
    expect(parseHashRoute("#/actors/203.0.113.70?scenario=scenario_3_coordinated_attack")).toEqual({
      view: "actors",
      id: "203.0.113.70",
      scenario: "scenario_3_coordinated_attack",
    });
    expect(parseHashRoute("#/parse-log")).toEqual({ view: "parse-log", id: null, scenario: null });
  });

  it("falls back to the overview for unknown views", () => {
    expect(parseHashRoute("#/nonsense/<script>alert(1)</script>")).toEqual({ view: "overview", id: null, scenario: null });
  });

  it("ignores scenario values that are not scenario IDs", () => {
    expect(parseHashRoute("#/campaigns?scenario=../../x").scenario).toBeNull();
  });

  it("decodes record IDs and drops broken or oversized ones", () => {
    expect(parseHashRoute("#/actors/2001%3Adb8%3A%3A1").id).toBe("2001:db8::1");
    expect(parseHashRoute("#/actors/%E0%A4%A").id).toBeNull();
    expect(parseHashRoute(`#/actors/${"a".repeat(300)}`).id).toBeNull();
  });
});

describe("formatHashRoute", () => {
  it("round-trips", () => {
    const route = { view: "actors" as const, id: "2001:db8::1", scenario: "scenario_3_coordinated_attack" };
    expect(parseHashRoute(formatHashRoute(route))).toEqual(route);
  });

  it("omits empty parts", () => {
    expect(formatHashRoute({ view: "overview", id: null, scenario: null })).toBe("#/overview");
  });
});

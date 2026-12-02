import { describe, expect, it } from "vitest";
import { SCENARIO_3, cloneScenario3 } from "../../testUtils";
import { escapeText, fence, inlineCode, table } from "../../utils/markdown";
import { buildIncidentReport, reportFileName } from "./incidentReport";

const CREATED = new Date("2026-12-04T08:00:00Z");
const report = buildIncidentReport(SCENARIO_3, CREATED);
const headings = (markdown: string) => markdown.split("\n").filter((line) => /^#{1,2} /.test(line));

describe("markdown helpers", () => {
  it("escapes text that a Markdown viewer would interpret", () => {
    expect(escapeText("<img src=x onerror=alert(1)> *a* _b_ [c](d) `e` | f\ng")).toBe(
      "\\<img src=x onerror=alert(1)\\> \\*a\\* \\_b\\_ \\[c\\](d) \\`e\\` \\| f g",
    );
  });

  it("makes code fences longer than any backtick run inside", () => {
    expect(fence("plain")).toBe("```\nplain\n```");
    expect(fence("a ``` b", "text")).toBe("````text\na ``` b\n````");
  });

  it("keeps inline code safe with backticks inside", () => {
    expect(inlineCode("abc")).toBe("`abc`");
    expect(inlineCode("a`b")).toBe("`` a`b ``");
  });

  it("keeps a pipe inside a table cell from splitting the cell", () => {
    expect(table(["A"], [[inlineCode("x|y")], [escapeText("p|q")]])).toBe("| A |\n| --- |\n| `x\\|y` |\n| p\\|q |");
  });
});

describe("buildIncidentReport", () => {
  it("has the brief's sections in order", () => {
    expect(headings(report)).toEqual([
      "# Incident report: Coordinated attack",
      "## Executive summary",
      "## Incident metadata",
      "## Affected actors",
      "## Timeline of findings",
      "## Detection evidence",
      "## ATT&CK mapping",
      "## Correlation findings",
      "## Recommended defensive actions",
      "## Limitations",
    ]);
  });

  it("summarises the scenario with the engine's numbers", () => {
    expect(report).toContain("85 events from 10 actors produced 8 findings, 3 of them alerts.");
    expect(report).toContain("One campaign links 192.0.2.80, 198.51.100.90 and 203.0.113.70 (confidence 70, strong).");
    expect(report).toContain("Highest risk: 203.0.113.70 (45, high), 192.0.2.80 (40, high), 192.0.2.99 (15, low).");
    expect(report).toContain("After its brute force, 198.51.100.90 logged in as `webadmin` at 07:07:00 UTC.");
    expect(report).toContain("covers the whole scenario");
  });

  it("documents every alert with raw evidence and hashes", () => {
    for (const alert of SCENARIO_3.alerts) {
      const finding = SCENARIO_3.findings.find((f) => f.finding_id === alert.finding_id)!;
      expect(report).toContain(`${finding.rule_id} ${finding.title} (${finding.source_ip})`);
      expect(report).toContain(`- Finding ID: \`${finding.finding_id}\``);
      expect(report).toContain(finding.rule_sha256);
      for (const item of finding.evidence) {
        expect(report).toContain(`\n${item.raw_log}\n`);
        expect(report).toContain(item.raw_sha256);
      }
    }
  });

  it("maps techniques and keeps the TL-004 note", () => {
    expect(report).toContain("| T1190 | TA0001 |");
    expect(report).toContain("TL-004 has no ATT&CK technique:");
  });

  it("explains the campaign and its links", () => {
    const campaign = SCENARIO_3.campaigns[0]!;
    expect(report).toContain(`### Campaign ${inlineCode(campaign.campaign_id)} (70, strong)`);
    expect(report).toContain("Identical payload +40");
    expect(report).toContain("3 links scored below the threshold of 60, so they do not group actors:");
    const weak = SCENARIO_3.correlation_edges.filter((e) => e.score < 60);
    expect(weak.some((e) => e.ip_a === "192.0.2.99" || e.ip_b === "192.0.2.99")).toBe(true);
    for (const edge of weak) expect(report).toContain(`| ${inlineCode(edge.ip_a)} and ${inlineCode(edge.ip_b)} | ${edge.score} |`);
  });

  it("recommends actions for what fired, including the login after the brute force", () => {
    expect(report).toContain("198.51.100.90 logged in as `webadmin` at 07:07:00 UTC after the brute force");
    expect(report).toContain("parameterised queries");
    expect(report).toContain("Block all campaign members together");
  });

  it("is deterministic for a fixed creation time", () => {
    expect(buildIncidentReport(SCENARIO_3, CREATED)).toBe(report);
    expect(report).toContain("2026-12-04T08:00:00Z");
  });

  it("cannot be broken out of its code fences or turned into HTML", () => {
    const analysis = cloneScenario3();
    const finding = analysis.findings.find((f) => f.status === "ALERT")!;
    finding.evidence[0]!.raw_log = 'GET /```\n# injected heading';
    finding.detection_reason = "<img src=x onerror=alert(1)>";
    const markdown = buildIncidentReport(analysis, CREATED);
    expect(markdown).toContain("````text\nGET /```\n# injected heading\n````");
    // Outside code fences, every "<" is backslash-escaped, so no viewer renders it as HTML.
    const outsideFences = markdown.replace(/^(`{3,})[^\n]*\n[\s\S]*?\n\1$/gm, "");
    expect(outsideFences).not.toMatch(/(^|[^\\])</m);
    expect(markdown).toContain("\\<img src=x onerror=alert(1)\\>");
  });

  it("stays coherent without alerts or campaigns", () => {
    const analysis = cloneScenario3();
    analysis.campaigns = [];
    analysis.correlation_edges = analysis.correlation_edges.filter((e) => e.score < 60);
    analysis.alerts = [];
    analysis.findings.forEach((f) => {
      f.status = "OBSERVED";
      f.alert_reason = null;
    });
    analysis.summary.total_alerts = 0;
    analysis.summary.total_campaigns = 0;
    const markdown = buildIncidentReport(analysis, CREATED);
    expect(markdown).toContain("No finding reached alert status.");
    expect(markdown).toContain("No campaign formed: no pair of actors reached the correlation threshold of 60; the strongest link scored 35.");
  });

  it("names the file after the scenario", () => {
    expect(reportFileName(SCENARIO_3)).toBe("threatlens-incident-scenario_3_coordinated_attack.md");
  });
});

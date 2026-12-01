import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SCENARIO_3, cloneScenario3 } from "../testUtils";
import { ParseLogPage } from "./ParseLogPage";

describe("ParseLogPage", () => {
  it("summarises a clean scenario", () => {
    render(<ParseLogPage analysis={SCENARIO_3} />);
    expect(screen.getByText(/^87 log lines read: 85 events parsed, 0 lines rejected and 2 lines skipped/)).toBeInTheDocument();
    expect(screen.getByText("No parse errors: every line was parsed or skipped as out of scope.")).toBeInTheDocument();
    const rows = within(screen.getByRole("table")).getAllByRole("row").map((row) => row.textContent);
    expect(rows[1]).toMatch(/^auth\.logValid line, not analysed .*2$/);
  });

  it("lists rejected lines with reason, detail and raw text, as text", () => {
    const analysis = cloneScenario3();
    analysis.parse_errors = [
      {
        source_file: "access.log",
        line_number: 12,
        reason: "invalid_request_line",
        raw_log: '203.0.113.9 - - [03/Dec/2026:14:01:00 +0700] "<script>alert(1)</script>" 400 0 "-" "-"',
        detail: "'<script>alert(1)</script>' is not 'METHOD /path HTTP/x.y'",
      },
    ];
    const { container } = render(<ParseLogPage analysis={analysis} />);
    const item = screen.getByRole("listitem", { name: "access.log line 12" });
    expect(item).toHaveTextContent("invalid_request_line");
    expect(within(item).getByText(/^203\.0\.113\.9 - - \[03\/Dec\/2026:14:01:00 \+0700\] "<script>/)).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
  });
});

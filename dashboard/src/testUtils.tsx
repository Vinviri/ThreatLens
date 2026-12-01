// Shared helpers for component tests. The fixture is real engine output (scenario 3).

import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { ReplayProvider } from "./features/replay/ReplayContext";
import { toMs } from "./features/replay/replayModel";
import scenarioFixture from "./fixtures/scenario_3_coordinated_attack.json";
import type { AnalysisOutput } from "./utils/analysisTypes";

export const SCENARIO_3 = scenarioFixture as unknown as AnalysisOutput;

export function cloneScenario3(): AnalysisOutput {
  return JSON.parse(JSON.stringify(scenarioFixture)) as AnalysisOutput;
}

/** Epoch milliseconds of a clock time on scenario 3's day, e.g. at("07:08:20"). */
export const at = (clock: string) => toMs(`2026-12-03T${clock}Z`);

export function renderWithReplay(ui: ReactElement, options: { analysis?: AnalysisOutput; time?: number } = {}) {
  return render(
    <ReplayProvider analysis={options.analysis ?? SCENARIO_3} initialTime={options.time}>
      {ui}
    </ReplayProvider>,
  );
}

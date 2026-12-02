import { Download } from "lucide-react";
import type { ScenarioIndexEntry } from "../utils/analysisTypes";

interface HeaderProps {
  scenarios: ScenarioIndexEntry[];
  selected: string | null;
  rulesetVersion: string | null;
  onSelect: (scenarioId: string) => void;
  /** Present once a scenario has loaded. */
  onExport?: () => void;
}

export function Header({ scenarios, selected, rulesetVersion, onSelect, onExport }: HeaderProps) {
  return (
    <header className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-4 py-2.5">
      <h1 className="text-[15px] font-medium tracking-tight">ThreatLens</h1>
      <label className="flex items-center gap-2 text-sm">
        <span className="sr-only">Scenario</span>
        <select
          value={selected ?? ""}
          onChange={(event) => onSelect(event.target.value)}
          className="rounded-md border border-line-strong bg-raised px-2.5 py-1 text-sm text-ink"
        >
          {scenarios.map((scenario) => (
            <option key={scenario.scenario_id} value={scenario.scenario_id}>
              {scenario.title}
            </option>
          ))}
        </select>
      </label>
      <p className="ml-auto text-xs text-ink-2">
        Synthetic data
        {rulesetVersion && (
          <>
            , ruleset <span className="font-mono">{rulesetVersion}</span>
          </>
        )}
      </p>
      {onExport && (
        <button
          type="button"
          onClick={onExport}
          className="flex items-center gap-1.5 rounded-md border border-line-strong bg-raised px-2.5 py-1 text-sm hover:border-ink-2"
        >
          <Download aria-hidden className="size-3.5" />
          Export report
        </button>
      )}
    </header>
  );
}

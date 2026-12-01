import { Header } from "./components/Header";
import { LoadFailed, Loading } from "./components/StatusMessage";
import { TabBar, VIEW_LABELS } from "./components/TabBar";
import { useHashRoute, type View } from "./hooks/useHashRoute";
import { useLoad } from "./hooks/useLoad";
import { PlaceholderPage } from "./pages/PlaceholderPage";
import type { AnalysisOutput, ScenarioIndex } from "./utils/analysisTypes";
import { formatRange } from "./utils/format";
import { loadAnalysis, loadIndex } from "./utils/loadAnalysis";

interface AppProps {
  /** Injected in tests; the browser's fetch otherwise. */
  fetchFn?: typeof fetch;
}

export default function App({ fetchFn = fetch }: AppProps) {
  const [route, navigate] = useHashRoute();
  const index = useLoad<ScenarioIndex>(() => loadIndex(fetchFn), "index");

  const scenarios = index.status === "ready" ? index.data.scenarios : [];
  const selected = scenarios.find((s) => s.scenario_id === route.scenario) ?? scenarios[0] ?? null;
  const analysis = useLoad<AnalysisOutput>(
    selected ? () => loadAnalysis(selected.file, fetchFn) : null,
    selected?.file ?? "none",
  );

  const selectScenario = (scenarioId: string) => navigate({ view: route.view, id: null, scenario: scenarioId });
  const selectView = (view: View) => navigate({ view, id: null, scenario: selected?.scenario_id ?? null });

  if (index.status === "loading") return <Loading what="scenarios" />;
  if (index.status === "error") return <LoadFailed message={index.message} />;

  const ready = analysis.status === "ready" ? analysis.data : null;
  return (
    <div className="flex min-h-screen flex-col">
      <Header
        scenarios={scenarios}
        selected={selected?.scenario_id ?? null}
        rulesetVersion={ready?.metadata.ruleset_version ?? null}
        onSelect={selectScenario}
      />
      {analysis.status === "loading" && <Loading what={selected?.title ?? "scenario"} />}
      {analysis.status === "error" && <LoadFailed message={analysis.message} />}
      {ready && (
        <>
          <section aria-label="Time range" className="border-b border-line px-4 py-3 text-sm">
            <p>{ready.metadata.scenario.description}</p>
            <p className="mt-1 text-xs text-ink-2">{formatRange(ready.events.map((event) => event.timestamp))}</p>
          </section>
          <TabBar current={route.view} onChange={selectView} />
          <main id={`panel-${route.view}`} role="tabpanel" aria-labelledby={`tab-${route.view}`} aria-label={VIEW_LABELS[route.view]}>
            <PlaceholderPage view={route.view} analysis={ready} />
          </main>
        </>
      )}
    </div>
  );
}

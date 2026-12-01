import { Header } from "./components/Header";
import { LoadFailed, Loading } from "./components/StatusMessage";
import { TabBar, VIEW_LABELS } from "./components/TabBar";
import { useHashRoute, type View } from "./hooks/useHashRoute";
import { useLoad } from "./hooks/useLoad";
import { ReplayProvider } from "./features/replay/ReplayContext";
import { TimeSpine } from "./features/replay/TimeSpine";
import { ActorsPage } from "./pages/ActorsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlaceholderPage } from "./pages/PlaceholderPage";
import type { AnalysisOutput, ScenarioIndex } from "./utils/analysisTypes";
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
  const openActor = (ip: string) => navigate({ view: "actors", id: ip, scenario: selected?.scenario_id ?? null });
  const openCampaign = (id: string) => navigate({ view: "campaigns", id, scenario: selected?.scenario_id ?? null });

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
      {ready && selected && (
        <ReplayProvider key={selected.scenario_id} analysis={ready}>
          <TimeSpine />
          <TabBar current={route.view} onChange={selectView} />
          <main id={`panel-${route.view}`} role="tabpanel" aria-labelledby={`tab-${route.view}`} aria-label={VIEW_LABELS[route.view]}>
            {route.view === "overview" && <OverviewPage analysis={ready} onOpenActor={openActor} onOpenCampaign={openCampaign} />}
            {route.view === "actors" && (
              <ActorsPage analysis={ready} selectedIp={route.id} onSelectActor={openActor} onOpenCampaign={openCampaign} />
            )}
            {(route.view === "campaigns" || route.view === "parse-log") && <PlaceholderPage view={route.view} analysis={ready} />}
          </main>
        </ReplayProvider>
      )}
    </div>
  );
}

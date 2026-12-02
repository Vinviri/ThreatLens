import { useEffect } from "react";
import { Header } from "./components/Header";
import { LoadFailed, Loading } from "./components/StatusMessage";
import { TabBar, VIEW_LABELS } from "./components/TabBar";
import { useHashRoute, type View } from "./hooks/useHashRoute";
import { useLoad } from "./hooks/useLoad";
import { InvestigationDrawer } from "./features/investigation/InvestigationDrawer";
import { exportIncidentReport } from "./features/investigation/incidentReport";
import { ReplayProvider } from "./features/replay/ReplayContext";
import { TimeSpine } from "./features/replay/TimeSpine";
import { ActorsPage } from "./pages/ActorsPage";
import { CampaignsPage } from "./pages/CampaignsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ParseLogPage } from "./pages/ParseLogPage";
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

  // The tab title names the scenario, so several open tabs stay distinguishable.
  const selectedTitle = selected?.title ?? null;
  useEffect(() => {
    document.title = selectedTitle ? `${selectedTitle} · ThreatLens` : "ThreatLens";
  }, [selectedTitle]);

  const scenarioId = selected?.scenario_id ?? null;
  const selectScenario = (next: string) => navigate({ view: route.view, id: null, scenario: next, finding: null });
  const selectView = (view: View) => navigate({ view, id: null, scenario: scenarioId, finding: null });
  // Opening an actor or a campaign keeps an open finding, so an investigation can follow its links.
  const openActor = (ip: string) => navigate({ view: "actors", id: ip, scenario: scenarioId, finding: route.finding });
  const openCampaign = (id: string) => navigate({ view: "campaigns", id, scenario: scenarioId, finding: route.finding });
  const openFinding = (findingId: string) => navigate({ ...route, scenario: scenarioId, finding: findingId });
  const closeFinding = () => navigate({ ...route, scenario: scenarioId, finding: null });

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
        onExport={ready ? () => exportIncidentReport(ready) : undefined}
      />
      {analysis.status === "loading" && <Loading what={selected?.title ?? "scenario"} />}
      {analysis.status === "error" && <LoadFailed message={analysis.message} />}
      {ready && selected && (
        <ReplayProvider key={selected.scenario_id} analysis={ready}>
          <TimeSpine onOpenFinding={openFinding} />
          <TabBar current={route.view} onChange={selectView} />
          <main id={`panel-${route.view}`} role="tabpanel" aria-labelledby={`tab-${route.view}`} aria-label={VIEW_LABELS[route.view]}>
            {route.view === "overview" && (
              <OverviewPage analysis={ready} onOpenActor={openActor} onOpenCampaign={openCampaign} onOpenFinding={openFinding} />
            )}
            {route.view === "actors" && (
              <ActorsPage
                analysis={ready}
                selectedIp={route.id}
                onSelectActor={openActor}
                onOpenCampaign={openCampaign}
                onOpenFinding={openFinding}
              />
            )}
            {route.view === "campaigns" && (
              <CampaignsPage
                analysis={ready}
                selectedCampaignId={route.id}
                onSelectCampaign={openCampaign}
                onOpenActor={openActor}
                onOpenFinding={openFinding}
              />
            )}
            {route.view === "parse-log" && <ParseLogPage analysis={ready} />}
          </main>
          {route.finding && (
            <InvestigationDrawer analysis={ready} findingId={route.finding} onClose={closeFinding} onOpenActor={openActor} />
          )}
        </ReplayProvider>
      )}
    </div>
  );
}

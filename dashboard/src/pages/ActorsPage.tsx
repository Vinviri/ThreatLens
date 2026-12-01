import { AttackBadges } from "../components/AttackBadges";
import { FindingButton } from "../components/FindingButton";
import { Panel } from "../components/Panel";
import { RiskBar } from "../components/RiskBar";
import { StatusPill } from "../components/StatusPill";
import { attackOf, breakdownAt, timelineAt } from "../features/actors/actorModel";
import { useReplay } from "../features/replay/ReplayContext";
import type { ActorAtT, FindingAtT } from "../features/replay/replayModel";
import type { AnalysisOutput } from "../utils/analysisTypes";
import { formatClock, plural } from "../utils/format";
import { riskMarks } from "../utils/levels";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "../utils/severity";

interface ActorsPageProps {
  analysis: AnalysisOutput;
  selectedIp: string | null;
  onSelectActor: (ip: string) => void;
  onOpenCampaign: (campaignId: string) => void;
  onOpenFinding: (findingId: string) => void;
}

export function ActorsPage({ analysis, selectedIp, onSelectActor, onOpenCampaign, onOpenFinding }: ActorsPageProps) {
  const { snapshot } = useReplay();
  const marks = riskMarks(analysis);
  const selected = selectedIp === null ? snapshot.actors[0] : snapshot.actors.find((a) => a.source_ip === selectedIp);

  return (
    <div className="grid gap-3 p-4 lg:grid-cols-[minmax(0,320px)_minmax(0,1fr)]">
      <Panel title="Actors" aside={plural(snapshot.actors.length, "actor") + " so far"}>
        {snapshot.actors.length === 0 ? (
          <p className="py-2 text-sm text-ink-2">No actor has appeared yet.</p>
        ) : (
          <ul>
            {snapshot.actors.map((actor) => {
              const current = actor.source_ip === selected?.source_ip;
              return (
                <li key={actor.source_ip}>
                  <button
                    type="button"
                    aria-current={current ? "true" : undefined}
                    onClick={() => onSelectActor(actor.source_ip)}
                    className={`flex w-full items-center gap-2.5 border-t border-line px-1.5 py-1.5 text-left first:border-t-0 ${
                      current ? "bg-raised" : "hover:bg-raised/60"
                    }`}
                  >
                    <span className="w-28 shrink-0 font-mono text-[13px]">{actor.source_ip}</span>
                    <RiskBar score={actor.scoreAtT} level={actor.levelAtT} marks={marks} className="w-16" />
                    <span className="w-6 text-right text-sm">{actor.scoreAtT}</span>
                    <span className="ml-auto">
                      <StatusPill status={actor.statusAtT} />
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </Panel>

      {selected ? (
        <ActorDetail actor={selected} findings={snapshot.findings.filter((f) => f.source_ip === selected.source_ip)} t={snapshot.t} onOpenCampaign={onOpenCampaign} onOpenFinding={onOpenFinding} marks={marks} />
      ) : (
        <NotYetVisible analysis={analysis} ip={selectedIp} />
      )}
    </div>
  );
}

interface ActorDetailProps {
  actor: ActorAtT;
  findings: FindingAtT[];
  t: number;
  marks: number[];
  onOpenCampaign: (campaignId: string) => void;
  onOpenFinding: (findingId: string) => void;
}

function ActorDetail({ actor, findings, t, marks, onOpenCampaign, onOpenFinding }: ActorDetailProps) {
  const breakdown = breakdownAt(findings);
  const timeline = timelineAt(actor, t);
  const findingById = new Map(findings.map((f) => [f.finding_id, f]));
  const lastActivity = timeline.at(-1)?.timestamp;

  return (
    <section aria-label={`Actor ${actor.source_ip}`} className="flex min-w-0 flex-col gap-3">
      <div className="rounded-lg border border-line bg-panel p-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <h2 className="font-mono text-lg">{actor.source_ip}</h2>
          <span className="text-lg">{actor.scoreAtT}</span>
          <span className="text-sm" style={{ color: SEVERITY_COLOR[actor.levelAtT] }}>
            {SEVERITY_LABEL[actor.levelAtT]} risk
          </span>
          <StatusPill status={actor.statusAtT} />
          <RiskBar score={actor.scoreAtT} level={actor.levelAtT} marks={marks} className="w-28" />
        </div>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-0.5 text-sm">
          <dt className="text-ink-2">First activity</dt>
          <dd>{formatClock(actor.first_seen)} UTC</dd>
          <dt className="text-ink-2">Last activity so far</dt>
          <dd>{lastActivity ? `${formatClock(lastActivity)} UTC` : "None yet"}</dd>
          <dt className="text-ink-2">Targets</dt>
          <dd>{actor.targets.join(", ")}</dd>
          <dt className="text-ink-2">Campaign</dt>
          <dd>
            {actor.campaignIdsAtT.length === 0 ? (
              <span className="text-ink-2">Not part of a campaign</span>
            ) : (
              actor.campaignIdsAtT.map((id) => (
                <button key={id} type="button" onClick={() => onOpenCampaign(id)} className="mr-2 font-mono text-[13px] text-link hover:underline">
                  {id}
                </button>
              ))
            )}
          </dd>
        </dl>
        <div className="mt-2.5">
          <AttackBadges attack={attackOf(findings)} />
        </div>
      </div>

      <Panel title="How the score adds up" aside="Repeats inside one window count once; each rule counts at most 3 windows">
        {breakdown.length === 0 ? (
          <p className="py-1 text-sm text-ink-2">No findings, so the score is 0.</p>
        ) : (
          <table className="w-full text-sm">
            <caption className="sr-only">Risk score breakdown by rule</caption>
            <thead>
              <tr className="text-left text-xs text-ink-2">
                <th className="py-1 font-normal">Rule</th>
                <th className="py-1 text-right font-normal">Points</th>
                <th className="py-1 text-right font-normal">Counted</th>
                <th className="py-1 text-right font-normal">Capped</th>
                <th className="py-1 text-right font-normal">Subtotal</th>
              </tr>
            </thead>
            <tbody>
              {breakdown.map((item) => (
                <tr key={item.rule_id} className="border-t border-line">
                  <td className="py-1">{item.rule_id}</td>
                  <td className="py-1 text-right">{item.risk_points}</td>
                  <td className="py-1 text-right">{item.counted_findings}</td>
                  <td className="py-1 text-right">{item.capped_findings}</td>
                  <td className="py-1 text-right">{item.subtotal}</td>
                </tr>
              ))}
              <tr className="border-t border-line-strong">
                <td className="py-1" colSpan={4}>
                  Risk score
                </td>
                <td className="py-1 text-right font-medium">{actor.scoreAtT}</td>
              </tr>
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title="Timeline" aside={plural(timeline.length, "entry")}>
        <ol>
          {timeline.map((entry) => {
            const finding = entry.entry_type === "finding" ? findingById.get(entry.ref_id) : undefined;
            return (
              <li key={`${entry.entry_type}-${entry.ref_id}`} className="flex items-baseline gap-3 border-t border-line py-1 text-sm first:border-t-0">
                <span className="w-16 shrink-0 text-ink-2">{formatClock(entry.timestamp)}</span>
                <span
                  aria-hidden
                  className="size-2 shrink-0 translate-y-[-1px] rounded-full"
                  style={{ background: finding ? SEVERITY_COLOR[finding.severity] : "var(--color-line-strong)" }}
                />
                {finding ? (
                  <FindingButton findingId={finding.finding_id} onOpen={onOpenFinding} className="min-w-0 break-words">
                    {entry.summary}
                  </FindingButton>
                ) : (
                  <span className="min-w-0 break-words text-ink-2">{entry.summary}</span>
                )}
              </li>
            );
          })}
        </ol>
      </Panel>
    </section>
  );
}

function NotYetVisible({ analysis, ip }: { analysis: AnalysisOutput; ip: string | null }) {
  const { index, seek } = useReplay();
  const known = index.actors.find(({ actor }) => actor.source_ip === ip);
  return (
    <div role="status" className="rounded-lg border border-line bg-panel p-4 text-sm">
      {known ? (
        <>
          <p>
            <span className="font-mono">{ip}</span> first appears at {formatClock(new Date(known.firstEventMs).toISOString())} UTC.
            Move the replay forward to see it.
          </p>
          <button
            type="button"
            onClick={() => seek(known.firstEventMs)}
            className="mt-2 rounded-md border border-line-strong bg-raised px-2.5 py-1 text-xs hover:border-ink-2"
          >
            Jump to first activity
          </button>
        </>
      ) : (
        <p>
          No actor {ip ? <span className="font-mono">{ip}</span> : null} in {analysis.metadata.scenario.title}.
        </p>
      )}
    </div>
  );
}

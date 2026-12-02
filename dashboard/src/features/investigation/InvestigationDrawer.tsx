// The investigation drawer: everything behind one finding, traceable to the raw log lines
// and the exact rule text that produced it. All engine text is rendered as React text.

import { Download, X } from "lucide-react";
import { useEffect, useRef, type ReactNode } from "react";
import type { AnalysisOutput, Finding, Status } from "../../utils/analysisTypes";
import { formatClock, plural } from "../../utils/format";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "../../utils/severity";
import { useReplay } from "../replay/ReplayContext";
import { exportIncidentReport } from "./incidentReport";

interface InvestigationDrawerProps {
  analysis: AnalysisOutput;
  findingId: string;
  onClose: () => void;
  onOpenActor: (ip: string) => void;
}

function statusText(finding: Finding, status: Status, escalation: number): string {
  const severity = SEVERITY_LABEL[finding.severity];
  if (status === "OBSERVED") return `${severity}, observed`;
  return finding.alert_reason === "actor_risk"
    ? `${severity}, alert because the actor's score reached ${escalation}`
    : `${severity}, alert by severity`;
}

function Badge({ children, tone }: { children: ReactNode; tone?: string }) {
  return (
    <span className="rounded border border-line-strong px-1.5 text-[11px] leading-5" style={tone ? { color: tone, borderColor: tone } : undefined}>
      {children}
    </span>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="border-t border-line pt-3">
      <h3 className="mb-1.5 text-sm font-medium">{title}</h3>
      {children}
    </section>
  );
}

export function InvestigationDrawer({ analysis, findingId, onClose, onOpenActor }: InvestigationDrawerProps) {
  const { snapshot, clock } = useReplay();
  const drawer = useRef<HTMLElement>(null);
  const finding = analysis.findings.find((f) => f.finding_id === findingId);
  const atT = snapshot.findings.find((f) => f.finding_id === findingId);

  // Remember what had focus when the drawer opened and give focus back on close,
  // so keyboard users continue where they were. Declared first: it must run before
  // the drawer takes focus.
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return () => {
      if (opener?.isConnected) opener.focus();
    };
  }, []);

  useEffect(() => {
    drawer.current?.focus();
  }, [findingId]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <aside
      ref={drawer}
      role="dialog"
      aria-modal="false"
      aria-labelledby="investigation-title"
      tabIndex={-1}
      className="fixed inset-y-0 right-0 z-20 flex w-full flex-col border-l border-line-strong bg-panel outline-none sm:w-[480px]"
    >
      <div className="flex items-start gap-3 border-b border-line px-4 py-3">
        <div className="min-w-0 flex-1">
          <h2 id="investigation-title" className="text-[15px] font-medium">
            {finding ? finding.title : "Finding not found"}
          </h2>
          <p className="mt-0.5 break-all font-mono text-[11px] text-ink-2">{findingId}</p>
        </div>
        <button type="button" onClick={onClose} aria-label="Close investigation" className="rounded p-1 text-ink-2 hover:text-ink">
          <X aria-hidden className="size-4" />
        </button>
      </div>

      {finding ? (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-4 py-3 text-sm">
          <div className="flex flex-wrap gap-1.5">
            <Badge tone={SEVERITY_COLOR[finding.severity]}>
              {statusText(finding, atT?.statusAtT ?? finding.status, analysis.metadata.configuration.risk.alert_escalation_score)}
            </Badge>
            <Badge>{finding.rule_id}</Badge>
            <Badge>{finding.mitre_technique ? `${finding.mitre_tactic ?? ""} / ${finding.mitre_technique}` : "No ATT&CK technique"}</Badge>
            <Badge>{finding.score_contribution > 0 ? `+${finding.score_contribution} risk` : "0 risk (window cap reached)"}</Badge>
            <Badge>Detected {formatClock(finding.timestamp)} UTC</Badge>
          </div>

          <p>
            Actor{" "}
            <button type="button" onClick={() => onOpenActor(finding.source_ip)} className="font-mono text-[13px] hover:underline">
              {finding.source_ip}
            </button>{" "}
            on {finding.target}
          </p>

          {!atT && (
            <p className="rounded-md border border-line-strong bg-raised p-2 text-xs">
              Detected at {formatClock(finding.timestamp)} UTC, after the current replay time (
              {formatClock(new Date(Math.max(clock.t, 0)).toISOString())} UTC). Move the replay forward to see it in context.
            </p>
          )}

          <Section title="Why it fired">
            <p className="break-words">{finding.detection_reason}</p>
            <ul className="mt-1.5 space-y-0.5">
              {finding.matched_conditions.map((condition) => (
                <li key={condition} className="break-all font-mono text-xs text-ink-2">
                  {condition}
                </li>
              ))}
            </ul>
            {finding.mitre_note && <p className="mt-1.5 text-xs text-ink-2">{finding.mitre_note}</p>}
          </Section>

          <Section title={`Evidence (${plural(finding.evidence.length, "log line")})`}>
            <ol className="space-y-2.5">
              {finding.evidence.map((item) => (
                <li key={item.event_id}>
                  <p className="text-xs text-ink-2">
                    {item.source_file}, line {item.line_number}, {formatClock(item.timestamp)} UTC
                    {item.duplicate_of && <> — duplicate of <span className="font-mono">{item.duplicate_of}</span>, not counted</>}
                  </p>
                  <pre className="mt-0.5 whitespace-pre-wrap break-all rounded-md border border-line bg-code p-2 font-mono text-[12px] leading-relaxed">
                    {item.raw_log}
                  </pre>
                  <p className="mt-0.5 break-all font-mono text-[11px] text-ink-2">SHA-256 {item.raw_sha256}</p>
                </li>
              ))}
            </ol>
          </Section>

          <Section title="Rule snapshot">
            <p className="break-all font-mono text-[11px] text-ink-2">SHA-256 {finding.rule_sha256}</p>
            <details className="mt-1.5">
              <summary className="cursor-pointer text-xs text-ink-2 hover:text-ink">Show the rule YAML used for this finding</summary>
              <pre className="mt-1.5 overflow-x-auto whitespace-pre rounded-md border border-line bg-code p-2 font-mono text-[12px] leading-relaxed">
                {finding.matched_rule_yaml}
              </pre>
            </details>
          </Section>
        </div>
      ) : (
        <p className="flex-1 px-4 py-3 text-sm text-ink-2">This finding is not part of {analysis.metadata.scenario.title}.</p>
      )}

      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-t border-line px-4 py-2.5">
        <p className="text-xs text-ink-2">The report covers the whole scenario.</p>
        <button
          type="button"
          onClick={() => exportIncidentReport(analysis)}
          className="flex items-center gap-1.5 rounded-md border border-line-strong bg-raised px-2.5 py-1 text-sm hover:border-ink-2"
        >
          <Download aria-hidden className="size-3.5" />
          Export incident report
        </button>
      </div>
    </aside>
  );
}

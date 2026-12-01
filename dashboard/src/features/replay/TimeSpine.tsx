// The time spine: event density, detections and campaign formation along the scenario's
// time axis, with the replay playhead and controls. It is the dashboard's one bold element.

import { Pause, Play, RotateCcw } from "lucide-react";
import { formatClock, plural } from "../../utils/format";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "../../utils/severity";
import { SPEEDS, type ReplayRange } from "./replayModel";
import { useReplay } from "./ReplayContext";

const AXIS_STEPS_MS = [60_000, 300_000, 600_000, 900_000, 1_800_000, 3_600_000];
const MAX_AXIS_LABELS = 7;
const SECOND = 1000;

const clockOf = (t: number) => formatClock(new Date(t).toISOString());

function axisTicks({ start, end }: ReplayRange): number[] {
  const step = AXIS_STEPS_MS.find((s) => (end - start) / s <= MAX_AXIS_LABELS - 1) ?? AXIS_STEPS_MS[AXIS_STEPS_MS.length - 1]!;
  const ticks: number[] = [];
  for (let t = Math.ceil(start / step) * step; t <= end; t += step) ticks.push(t);
  return ticks;
}

export function TimeSpine({ onOpenFinding }: { onOpenFinding: (findingId: string) => void }) {
  const { clock, snapshot, index, spine, play, pause, reset, seek, setSpeed } = useReplay();
  const { start, end } = index.range;
  const span = Math.max(1, end - start);
  const toPercent = (t: number) => `${(Math.min(1, Math.max(0, (t - start) / span)) * 100).toFixed(3)}%`;
  const totalFindings = index.findings.length;

  let status: string;
  if (clock.t < start) status = "Before the first event";
  else if (clock.t >= end && !clock.playing) status = `Full scenario, ${plural(totalFindings, "finding")}`;
  else {
    status = `${snapshot.counts.findings} of ${plural(totalFindings, "finding")} so far`;
    if (snapshot.counts.campaigns > 0) status += `, ${plural(snapshot.counts.campaigns, "campaign")} formed`;
  }

  // Alternate overlapping dots between two lanes so simultaneous findings stay visible.
  const lanes: number[] = [];
  spine.findings.forEach((finding, i) => {
    const previous = spine.findings[i - 1];
    lanes.push(previous && finding.position - previous.position < 0.012 ? 1 - lanes[i - 1]! : 0);
  });

  return (
    <section aria-label="Replay" className="border-b border-line px-4 pb-2.5 pt-3">
      <div className="relative h-[78px]">
        <svg
          aria-hidden
          className="absolute inset-x-0 bottom-[20px] h-[34px] w-full"
          viewBox={`0 0 ${spine.buckets.length} 34`}
          preserveAspectRatio="none"
        >
          {spine.buckets.map((bucket, i) => {
            const height = bucket.count === 0 ? 0 : Math.max(2, (bucket.count / spine.maxCount) * 34);
            const reached = bucket.start <= clock.t;
            return (
              <rect key={i} x={i + 0.1} y={34 - height} width={0.8} height={height} fill={reached ? "#3a4350" : "#262c35"} />
            );
          })}
        </svg>

        {spine.findings.map((finding, i) => {
          const shown = finding.t <= clock.t;
          return (
            <button
              key={finding.finding_id}
              type="button"
              onClick={() => {
                pause();
                seek(finding.t);
                onOpenFinding(finding.finding_id);
              }}
              aria-label={`${finding.rule_id} ${finding.title}, ${SEVERITY_LABEL[finding.severity]}, ${finding.source_ip} at ${clockOf(finding.t)} UTC`}
              title={`${finding.rule_id} ${finding.title} (${finding.source_ip}, ${clockOf(finding.t)})`}
              className="absolute size-2.5 -translate-x-1/2 rounded-full"
              style={{
                left: toPercent(finding.t),
                top: lanes[i] ? 13 : 2,
                background: shown ? SEVERITY_COLOR[finding.severity] : "#4a515c",
              }}
            />
          );
        })}

        {spine.campaigns.map((campaign) => (
          <span
            key={campaign.campaign_id}
            role="img"
            aria-label={`Campaign ${campaign.campaign_id} formed at ${clockOf(campaign.t)} UTC`}
            className="absolute top-[24px] size-2.5 -translate-x-1/2 rotate-45 border-[1.5px]"
            style={{ left: toPercent(campaign.t), borderColor: campaign.t <= clock.t ? "var(--color-link)" : "#4a515c" }}
          />
        ))}

        <span aria-hidden className="absolute bottom-[20px] top-0 w-px bg-ink" style={{ left: toPercent(clock.t) }} />

        {axisTicks(index.range).map((t) => (
          <span key={t} className="absolute bottom-0 -translate-x-1/2 text-[11px] text-ink-2" style={{ left: toPercent(t) }}>
            {clockOf(t).slice(0, 5)}
          </span>
        ))}
      </div>

      <input
        type="range"
        aria-label="Replay time"
        aria-valuetext={`${clockOf(Math.max(clock.t, start))} UTC`}
        min={start - 1}
        max={end}
        step={SECOND}
        value={clock.t}
        onChange={(event) => seek(Number(event.target.value))}
        className="mt-1 h-1 w-full cursor-pointer accent-[var(--color-ink)]"
      />

      <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-2 text-sm">
        <button
          type="button"
          onClick={clock.playing ? pause : play}
          aria-label={clock.playing ? "Pause replay" : "Play replay"}
          className="rounded-md border border-line-strong bg-raised p-1.5 hover:border-ink-2"
        >
          {clock.playing ? <Pause aria-hidden className="size-4" /> : <Play aria-hidden className="size-4" />}
        </button>
        <button
          type="button"
          onClick={reset}
          aria-label="Reset replay"
          className="rounded-md border border-line-strong bg-raised p-1.5 hover:border-ink-2"
        >
          <RotateCcw aria-hidden className="size-4" />
        </button>
        <div role="group" aria-label="Replay speed" className="flex">
          {SPEEDS.map((speed) => (
            <button
              key={speed}
              type="button"
              aria-pressed={clock.speed === speed}
              onClick={() => setSpeed(speed)}
              className={`border border-line-strong px-2.5 py-1 text-xs first:rounded-l-md last:rounded-r-md ${
                clock.speed === speed ? "bg-ink text-ground" : "bg-raised text-ink"
              }`}
            >
              {speed}×
            </button>
          ))}
        </div>
        <span className="ml-1">{clockOf(Math.max(clock.t, start))} UTC</span>
        <span className="text-xs text-ink-2">{status}</span>
        <span aria-hidden className="ml-auto hidden gap-3 text-[11px] text-ink-2 md:flex">
          {SEVERITIES.map((severity) => (
            <span key={severity} className="flex items-center gap-1">
              <span className="size-2 rounded-full" style={{ background: SEVERITY_COLOR[severity] }} />
              {SEVERITY_LABEL[severity]}
            </span>
          ))}
          <span className="flex items-center gap-1">
            <span className="size-2 rotate-45 border border-link" />
            Campaign formed
          </span>
        </span>
      </div>
    </section>
  );
}

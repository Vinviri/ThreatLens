import type { Status } from "../utils/analysisTypes";

export function StatusPill({ status }: { status: Status }) {
  return status === "ALERT" ? (
    <span className="rounded border border-high/45 px-1.5 text-[11px] leading-5 text-high">Alert</span>
  ) : (
    <span className="rounded border border-line-strong px-1.5 text-[11px] leading-5 text-ink-2">Observed</span>
  );
}

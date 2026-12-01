// Small display helpers. All times in the data are UTC ISO strings.

/** "2026-12-03T07:08:20Z" -> "07:08:20". */
export function formatClock(timestamp: string): string {
  return timestamp.slice(11, 19);
}

/** "2026-12-03T07:08:20Z" -> "2026-12-03". */
export function formatDate(timestamp: string): string {
  return timestamp.slice(0, 10);
}

/** "2026-12-03, 07:00:00–07:11:45 UTC" for a list of timestamps (sorted or not). */
export function formatRange(timestamps: string[]): string {
  if (timestamps.length === 0) return "No events";
  const sorted = [...timestamps].sort();
  const first = sorted[0]!;
  const last = sorted[sorted.length - 1]!;
  return `${formatDate(first)}, ${formatClock(first)}–${formatClock(last)} UTC`;
}

/** "1 finding" / "3 findings". */
export function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

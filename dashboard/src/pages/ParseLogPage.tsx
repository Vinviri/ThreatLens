import { Panel } from "../components/Panel";
import type { AnalysisOutput } from "../utils/analysisTypes";
import { plural } from "../utils/format";

const SKIP_REASON: Record<string, string> = {
  unsupported_message: "Valid line, not analysed (another program, or an sshd message outside the three supported kinds)",
  empty_line: "Empty line",
};

/** What the strict parsers rejected or skipped. It describes the input files, so it ignores replay time. */
export function ParseLogPage({ analysis }: { analysis: AnalysisOutput }) {
  const errors = analysis.parse_errors;
  const skippedGroups = new Map<string, { file: string; reason: string; count: number }>();
  analysis.skipped_lines.forEach((line) => {
    const key = `${line.source_file}|${line.reason}`;
    const group = skippedGroups.get(key) ?? { file: line.source_file, reason: line.reason, count: 0 };
    group.count += 1;
    skippedGroups.set(key, group);
  });
  const totalLines = analysis.events.length + errors.length + analysis.skipped_lines.length;

  return (
    <div className="flex flex-col gap-3 p-4">
      <p className="max-w-3xl text-sm text-ink-2">
        {plural(totalLines, "log line")} read: {plural(analysis.events.length, "event")} parsed,{" "}
        {plural(errors.length, "line")} rejected and {plural(analysis.skipped_lines.length, "line")} skipped as out of scope.
        This view describes the input files, so it does not follow the replay time.
      </p>

      <Panel title="Rejected lines" aside={errors.length > 0 ? "Strict parsing: nothing is guessed" : undefined}>
        {errors.length === 0 ? (
          <p className="py-1 text-sm text-ink-2">No parse errors: every line was parsed or skipped as out of scope.</p>
        ) : (
          <ol>
            {errors.map((error) => (
              <li
                key={`${error.source_file}:${error.line_number}`}
                aria-label={`${error.source_file} line ${error.line_number}`}
                className="border-t border-line py-2 first:border-t-0"
              >
                <p className="flex flex-wrap gap-x-3 text-sm">
                  <span className="text-ink-2">
                    {error.source_file}, line {error.line_number}
                  </span>
                  <span className="font-mono text-[13px] text-high">{error.reason}</span>
                  <span className="min-w-0 break-words">{error.detail}</span>
                </p>
                <pre className="mt-1 whitespace-pre-wrap break-all rounded-md border border-line bg-code p-2 font-mono text-[12px]">
                  {error.raw_log}
                </pre>
              </li>
            ))}
          </ol>
        )}
      </Panel>

      <Panel title="Skipped lines">
        {skippedGroups.size === 0 ? (
          <p className="py-1 text-sm text-ink-2">No lines were skipped.</p>
        ) : (
          <table className="w-full text-sm">
            <caption className="sr-only">Skipped lines by file and reason</caption>
            <thead>
              <tr className="text-left text-xs text-ink-2">
                <th className="py-1 font-normal">File</th>
                <th className="py-1 font-normal">Reason</th>
                <th className="py-1 text-right font-normal">Lines</th>
              </tr>
            </thead>
            <tbody>
              {[...skippedGroups.values()].map((group) => (
                <tr key={`${group.file}|${group.reason}`} className="border-t border-line align-top">
                  <td className="py-1 pr-3">{group.file}</td>
                  <td className="py-1 pr-3">{SKIP_REASON[group.reason] ?? group.reason}</td>
                  <td className="py-1 text-right">{group.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}

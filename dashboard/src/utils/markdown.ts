// Markdown building blocks that keep untrusted text inert.
// Raw text goes in code fences or inline code; anything else is escaped so a Markdown
// viewer cannot turn it into formatting, links or HTML.

const SPECIAL = /[\\`*_[\]<>|]/g;

/** Escape text for use in a paragraph or table cell. Newlines become spaces. */
export function escapeText(text: string): string {
  return text.replace(/\r?\n/g, " ").replace(SPECIAL, (character) => `\\${character}`);
}

function longestBacktickRun(text: string): number {
  return Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
}

/** Inline code that stays intact even if the text contains backticks. */
export function inlineCode(text: string): string {
  const single = text.replace(/\r?\n/g, " ");
  const run = longestBacktickRun(single);
  if (run === 0) return `\`${single}\``;
  const ticks = "`".repeat(run + 1);
  return `${ticks} ${single} ${ticks}`;
}

/** A fenced code block whose fence is longer than any backtick run in the text. */
export function fence(text: string, info = ""): string {
  const ticks = "`".repeat(Math.max(3, longestBacktickRun(text) + 1));
  return `${ticks}${info}\n${text}\n${ticks}`;
}

/**
 * A GFM table; cells must already be escaped or inline code. GFM splits cells on "|"
 * even inside code spans, so any pipe not yet escaped gets a backslash.
 */
export function table(headers: string[], rows: string[][]): string {
  const cell = (text: string) => text.replace(/(?<!\\)\|/g, "\\|");
  return [
    `| ${headers.map(cell).join(" | ")} |`,
    `| ${headers.map(() => "---").join(" | ")} |`,
    ...rows.map((row) => `| ${row.map(cell).join(" | ")} |`),
  ].join("\n");
}

// Saves generated text as a file, entirely in the browser: a Blob behind a temporary object
// URL, clicked through a detached link. Nothing is uploaded or sent anywhere.

export const MARKDOWN_TYPE = "text/markdown;charset=utf-8";

/** How long the object URL stays valid; some browsers read the Blob after the click returns. */
export const REVOKE_AFTER_MS = 10_000;

export function downloadText(fileName: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  link.rel = "noopener";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), REVOKE_AFTER_MS);
}

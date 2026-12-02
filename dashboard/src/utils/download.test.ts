import { afterEach, describe, expect, it, vi } from "vitest";
import { MARKDOWN_TYPE, REVOKE_AFTER_MS, downloadText } from "./download";

describe("downloadText", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("saves the text as a Blob under the given name and revokes the URL", async () => {
    vi.useFakeTimers();
    const blobs: Blob[] = [];
    URL.createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return "blob:threatlens/1";
    });
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      expect(this.download).toBe("report.md");
      expect(this.href).toBe("blob:threatlens/1");
    });

    downloadText("report.md", "# Title\n", MARKDOWN_TYPE);

    expect(click).toHaveBeenCalledTimes(1);
    expect(blobs[0]!.type).toBe(MARKDOWN_TYPE);
    expect(await blobs[0]!.text()).toBe("# Title\n");
    expect(URL.revokeObjectURL).not.toHaveBeenCalled();
    vi.advanceTimersByTime(REVOKE_AFTER_MS);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:threatlens/1");
  });
});

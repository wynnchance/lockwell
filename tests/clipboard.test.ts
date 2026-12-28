import { afterEach, describe, expect, it, vi } from "vitest";
import { clearClipboardIfUnchanged, copySecret } from "../src/lib/clipboard.ts";

describe("clipboard clearing", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("clears the clipboard only when it still holds the copied secret", async () => {
    let clipboard = "unrelated notes";
    vi.stubGlobal("window", globalThis);
    vi.stubGlobal("navigator", {
      clipboard: {
        writeText: async (value: string) => {
          clipboard = value;
        },
        readText: async () => clipboard,
      },
    });
    await copySecret("vault-password", 0);
    clipboard = "something the user copied later";
    expect(await clearClipboardIfUnchanged()).toBe(false);
    expect(clipboard).toBe("something the user copied later");

    await copySecret("vault-password", 0);
    expect(await clearClipboardIfUnchanged()).toBe(true);
    expect(clipboard).toBe("");
  });

  it("leaves unrelated clipboard contents alone when reading fails", async () => {
    let clipboard = "keep me";
    vi.stubGlobal("window", globalThis);
    vi.stubGlobal("navigator", {
      clipboard: {
        writeText: async (value: string) => {
          clipboard = value;
        },
        readText: async () => {
          throw new Error("clipboard read blocked");
        },
      },
    });
    await copySecret("vault-password", 0);
    clipboard = "keep me";
    expect(await clearClipboardIfUnchanged()).toBe(false);
    expect(clipboard).toBe("keep me");
  });
});

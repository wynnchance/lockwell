import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type ClipboardModule = typeof import("../src/lib/clipboard.ts");

interface FakeBrowser {
  clipboard: string;
  focused: boolean;
  reads: number;
  window: EventTarget;
  fire(type: string): Promise<void>;
}

function fakeBrowser(options: {
  readText?: (browser: FakeBrowser) => Promise<string>;
  writeText?: (browser: FakeBrowser, value: string) => Promise<void>;
  permissions?: { query: (descriptor: { name: string }) => Promise<{ state: string }> };
} = {}): FakeBrowser {
  const target = new EventTarget();
  Object.assign(target, {
    setTimeout: (handler: () => void, ms: number) => setTimeout(handler, ms),
    clearTimeout: (id: ReturnType<typeof setTimeout>) => clearTimeout(id),
  });
  const browser: FakeBrowser = {
    clipboard: "",
    focused: true,
    reads: 0,
    window: target,
    async fire(type: string) {
      target.dispatchEvent(new Event(type));
      // Let the clear attempt that the event started run to completion.
      await vi.advanceTimersByTimeAsync(0);
    },
  };
  vi.stubGlobal("window", target);
  vi.stubGlobal("document", {
    hasFocus: () => browser.focused,
    addEventListener: () => undefined,
  });
  vi.stubGlobal("navigator", {
    permissions: options.permissions,
    clipboard: {
      writeText: async (value: string) => {
        if (options.writeText) {
          await options.writeText(browser, value);
        } else {
          browser.clipboard = value;
        }
      },
      readText: async () => {
        browser.reads += 1;
        return options.readText ? options.readText(browser) : browser.clipboard;
      },
    },
  });
  return browser;
}

describe("clipboard clearing", () => {
  let clipboardModule: ClipboardModule;

  beforeEach(async () => {
    vi.useFakeTimers();
    vi.resetModules();
    clipboardModule = await import("../src/lib/clipboard.ts");
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("clears the clipboard only when it still holds the copied secret", async () => {
    const browser = fakeBrowser();
    await clipboardModule.copySecret("vault-password", 0);
    browser.clipboard = "something the user copied later";
    expect(await clipboardModule.clearClipboardIfUnchanged()).toBe(false);
    expect(browser.clipboard).toBe("something the user copied later");

    await clipboardModule.copySecret("vault-password", 0);
    expect(await clipboardModule.clearClipboardIfUnchanged()).toBe(true);
    expect(browser.clipboard).toBe("");
  });

  it("clears on the timer while Lockwell is in front", async () => {
    const browser = fakeBrowser();
    await clipboardModule.copySecret("vault-password", 30);
    await vi.advanceTimersByTimeAsync(29_000);
    expect(browser.clipboard).toBe("vault-password");
    await vi.advanceTimersByTimeAsync(1_500);
    expect(browser.clipboard).toBe("");
  });

  it("waits until Lockwell is in front again when the timer fires in the background", async () => {
    const browser = fakeBrowser();
    await clipboardModule.copySecret("vault-password", 30);
    browser.focused = false;
    await vi.advanceTimersByTimeAsync(31_000);
    // The browser would have refused, so the password is still there, and the clear is pending.
    expect(browser.clipboard).toBe("vault-password");

    browser.focused = true;
    await browser.fire("focus");
    expect(browser.clipboard).toBe("");
  });

  it("does not clear early if the user comes back before the delay is up", async () => {
    const browser = fakeBrowser();
    await clipboardModule.copySecret("vault-password", 30);
    browser.focused = false;
    await vi.advanceTimersByTimeAsync(5_000);
    browser.focused = true;
    await browser.fire("focus");
    expect(browser.clipboard).toBe("vault-password");
  });

  it("clears without reading where reading would prompt the user", async () => {
    // Firefox-style: no clipboard-read permission to query, so reading is never attempted.
    const browser = fakeBrowser({
      permissions: {
        query: async () => {
          throw new TypeError("clipboard-read is not a valid permission name");
        },
      },
    });
    await clipboardModule.copySecret("vault-password", 30);
    await vi.advanceTimersByTimeAsync(31_000);
    expect(browser.reads).toBe(0);
    expect(browser.clipboard).toBe("");
  });

  it("clears anyway when the clipboard cannot be read", async () => {
    const browser = fakeBrowser({
      readText: async () => {
        throw new Error("clipboard read blocked");
      },
    });
    await clipboardModule.copySecret("vault-password", 0);
    expect(await clipboardModule.clearClipboardIfUnchanged()).toBe(true);
    expect(browser.clipboard).toBe("");
  });

  it("retries on the next click when the browser needs one to write the clipboard", async () => {
    let allowWrite = true;
    const browser = fakeBrowser({
      writeText: async (state, value) => {
        if (!allowWrite) {
          throw new Error("write needs a user gesture");
        }
        state.clipboard = value;
      },
    });
    await clipboardModule.copySecret("vault-password", 30);
    allowWrite = false;
    await vi.advanceTimersByTimeAsync(31_000);
    expect(browser.clipboard).toBe("vault-password");

    allowWrite = true;
    await browser.fire("pointerdown");
    expect(browser.clipboard).toBe("");
  });

  it("leaves a newer copied secret alone until its own delay is up", async () => {
    const browser = fakeBrowser();
    await clipboardModule.copySecret("first-password", 10);
    await vi.advanceTimersByTimeAsync(8_000);
    await clipboardModule.copySecret("second-password", 10);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(browser.clipboard).toBe("second-password");
    await vi.advanceTimersByTimeAsync(6_000);
    expect(browser.clipboard).toBe("");
  });
});

let clearTimer: number | null = null;
let lastCopied = "";

export async function copySecret(
  value: string,
  clearAfterSeconds: number,
): Promise<void> {
  await navigator.clipboard.writeText(value);
  lastCopied = value;
  if (clearTimer !== null) {
    window.clearTimeout(clearTimer);
    clearTimer = null;
  }
  if (clearAfterSeconds > 0) {
    clearTimer = window.setTimeout(() => {
      void clearClipboardIfUnchanged();
    }, clearAfterSeconds * 1000);
  }
}

export async function clearClipboardIfUnchanged(): Promise<void> {
  try {
    const current = await navigator.clipboard.readText();
    if (current === lastCopied) {
      await navigator.clipboard.writeText("");
    }
  } catch {
    try {
      await navigator.clipboard.writeText("");
    } catch {
      // Clipboard access can be blocked by the browser.
    }
  } finally {
    lastCopied = "";
    clearTimer = null;
  }
}

export function cancelClipboardClear(): void {
  if (clearTimer !== null) {
    window.clearTimeout(clearTimer);
    clearTimer = null;
  }
}

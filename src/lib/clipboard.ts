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

export async function clearClipboardIfUnchanged(): Promise<boolean> {
  try {
    const current = await navigator.clipboard.readText();
    if (current === lastCopied && lastCopied) {
      await navigator.clipboard.writeText("");
      lastCopied = "";
      clearTimer = null;
      return true;
    }
    lastCopied = "";
    clearTimer = null;
    return false;
  } catch {
    // If the clipboard cannot be read, leave its contents alone.
    lastCopied = "";
    clearTimer = null;
    return false;
  }
}

export function cancelClipboardClear(): void {
  if (clearTimer !== null) {
    window.clearTimeout(clearTimer);
    clearTimer = null;
  }
}


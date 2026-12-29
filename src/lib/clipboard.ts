// Clears a copied secret from the clipboard after a delay.
//
// Browsers only let a page touch the clipboard while it is in front, and some only during a
// click or key press. So the clear cannot always run on the timer. When it cannot, it stays
// pending and runs the next time Lockwell is in front or is clicked or typed in.

const MAX_CLEAR_ATTEMPTS = 8;

let clearTimer: number | null = null;
let lastCopied = "";
let clearDueAt: number | null = null;
let attempts = 0;
let listening = false;

function reset(): void {
  lastCopied = "";
  clearDueAt = null;
  attempts = 0;
  if (clearTimer !== null) {
    window.clearTimeout(clearTimer);
    clearTimer = null;
  }
}

function pageHasFocus(): boolean {
  if (typeof document === "undefined" || typeof document.hasFocus !== "function") {
    return true;
  }
  return document.hasFocus();
}

/**
 * Whether the clipboard can be read to check that it still holds the copied secret. Asking a
 * browser that does not grant this silently would put a paste prompt in front of the user, so
 * those browsers are never asked.
 */
async function canReadClipboard(): Promise<boolean> {
  if (typeof navigator.clipboard?.readText !== "function") {
    return false;
  }
  const permissions = navigator.permissions;
  if (!permissions?.query) {
    return true;
  }
  try {
    const status = await permissions.query({ name: "clipboard-read" as PermissionName });
    return status.state !== "denied";
  } catch {
    // This browser has no clipboard-read permission: reading would prompt or fail.
    return false;
  }
}

function retryWhenPossible(): void {
  if (clearDueAt !== null && Date.now() >= clearDueAt && lastCopied) {
    void clearClipboardIfUnchanged();
  }
}

function listenForReturn(): void {
  if (listening || typeof window === "undefined" || typeof window.addEventListener !== "function") {
    return;
  }
  listening = true;
  window.addEventListener("focus", retryWhenPossible);
  // A click or key press is what some browsers require before the clipboard may be written.
  window.addEventListener("pointerdown", retryWhenPossible, true);
  window.addEventListener("keydown", retryWhenPossible, true);
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", retryWhenPossible);
  }
}

export async function copySecret(
  value: string,
  clearAfterSeconds: number,
): Promise<void> {
  await navigator.clipboard.writeText(value);
  reset();
  lastCopied = value;
  if (clearAfterSeconds > 0) {
    clearDueAt = Date.now() + clearAfterSeconds * 1000;
    listenForReturn();
    clearTimer = window.setTimeout(() => {
      clearTimer = null;
      void clearClipboardIfUnchanged();
    }, clearAfterSeconds * 1000);
  }
}

/**
 * Empties the clipboard if it still holds the copied secret. Returns true once it has been
 * cleared. Returns false if the user has copied something else since, or if the browser will
 * not allow it yet, in which case the clear stays pending.
 */
export async function clearClipboardIfUnchanged(): Promise<boolean> {
  const secret = lastCopied;
  if (!secret) {
    return false;
  }
  if (!pageHasFocus()) {
    // Not in front: the browser would refuse. Try again when Lockwell is in front.
    clearDueAt = clearDueAt ?? Date.now();
    listenForReturn();
    return false;
  }
  attempts += 1;
  if (await canReadClipboard()) {
    try {
      const current = await navigator.clipboard.readText();
      if (current !== secret) {
        // The user has copied something else. Leave it alone.
        if (lastCopied === secret) {
          reset();
        }
        return false;
      }
    } catch {
      // Could not check. Fall through and clear anyway: leaving a password behind is worse
      // than replacing whatever is there.
    }
  }
  if (lastCopied !== secret) {
    // A newer secret was copied while this one was being checked.
    return false;
  }
  try {
    await navigator.clipboard.writeText("");
    reset();
    return true;
  } catch {
    if (attempts >= MAX_CLEAR_ATTEMPTS) {
      reset();
    } else {
      clearDueAt = clearDueAt ?? Date.now();
      listenForReturn();
    }
    return false;
  }
}

export function cancelClipboardClear(): void {
  reset();
}

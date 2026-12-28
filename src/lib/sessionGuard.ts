let epoch = 1;
let writesAllowed = true;
let controller = new AbortController();

export class VaultWriteCancelledError extends Error {
  constructor() {
    super("Vault write cancelled");
    this.name = "VaultWriteCancelledError";
  }
}

export function captureEpoch(): number {
  return epoch;
}

export function vaultWritesAllowed(): boolean {
  return writesAllowed;
}

export function isEpochCurrent(value: number): boolean {
  return writesAllowed && value === epoch;
}

export function sessionAbortSignal(): AbortSignal {
  return controller.signal;
}

export function suspendVaultWrites(): number {
  writesAllowed = false;
  epoch += 1;
  controller.abort();
  controller = new AbortController();
  return epoch;
}

export function resumeVaultWrites(): void {
  writesAllowed = true;
}

export function drainSession(): number {
  return epoch;
}

export function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

export function isCancelledWrite(error: unknown): boolean {
  return (
    error instanceof VaultWriteCancelledError ||
    (error instanceof Error && error.name === "VaultWriteCancelledError") ||
    isAbortError(error)
  );
}

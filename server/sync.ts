export interface VaultWriteInput {
  currentRevision: number;
  expectedRevision: number;
}

export type VaultWriteResult =
  | { ok: true; nextRevision: number }
  | { ok: false; conflict: true; currentRevision: number };

export function applyVaultWrite(input: VaultWriteInput): VaultWriteResult {
  if (!Number.isInteger(input.expectedRevision) || input.expectedRevision < 1) {
    return {
      ok: false,
      conflict: true,
      currentRevision: input.currentRevision,
    };
  }
  if (input.expectedRevision !== input.currentRevision) {
    return {
      ok: false,
      conflict: true,
      currentRevision: input.currentRevision,
    };
  }
  return { ok: true, nextRevision: input.currentRevision + 1 };
}

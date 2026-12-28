import type { EncryptedBlob } from "./types";

export const QUARANTINE_FORMAT = "lockwell-quarantine";

export interface QuarantineRecord {
  format: typeof QUARANTINE_FORMAT;
  email: string;
  vault: EncryptedBlob;
  revision: number;
  updatedAt: string;
  quarantinedAt: string;
  reason: "pending-decrypt-failed";
}

export function buildQuarantineRecord(input: {
  email: string;
  vault: EncryptedBlob;
  revision: number;
  updatedAt: string;
  quarantinedAt?: string;
}): QuarantineRecord {
  return {
    format: QUARANTINE_FORMAT,
    email: input.email.trim().toLowerCase(),
    vault: { iv: input.vault.iv, ciphertext: input.vault.ciphertext },
    revision: input.revision,
    updatedAt: input.updatedAt,
    quarantinedAt: input.quarantinedAt ?? new Date().toISOString(),
    reason: "pending-decrypt-failed",
  };
}

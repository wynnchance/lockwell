import type { AccountRecord, RemoteVault } from "./types";

export type LoginDecision =
  | { action: "use-remote" }
  | { action: "keep-local-and-push" }
  | { action: "conflict" }
  | { action: "quarantine" };

export function decideLoginVault(
  local: AccountRecord | null,
  remote: Pick<RemoteVault, "revision" | "ciphertext" | "iv">,
  options: { localDecryptable?: boolean } = {},
): LoginDecision {
  if (local?.pendingSync && options.localDecryptable === false) {
    return { action: "quarantine" };
  }
  if (!local?.pendingSync) {
    return { action: "use-remote" };
  }
  const sameBlob =
    local.vault.ciphertext === remote.ciphertext && local.vault.iv === remote.iv;
  if (sameBlob && local.revision === remote.revision) {
    return { action: "use-remote" };
  }
  if (local.revision === remote.revision) {
    return { action: "keep-local-and-push" };
  }
  return { action: "conflict" };
}

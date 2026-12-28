import type { AccountRecord, RemoteVault } from "./types";

export type LoginDecision =
  | { action: "use-remote" }
  | { action: "keep-local-and-push" }
  | { action: "conflict" };

export function decideLoginVault(
  local: AccountRecord | null,
  remote: Pick<RemoteVault, "revision" | "ciphertext" | "iv">,
): LoginDecision {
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

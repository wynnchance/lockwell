import { ApiError, fetchVault, isConflictError, putVault } from "./api";
import { encryptVault } from "./crypto";
import { loadAccount, saveAccount } from "./idb";
import type { AccountRecord, EncryptedBlob, RemoteVault, VaultData } from "./types";

export interface SyncOutcome {
  account: AccountRecord;
  conflict: RemoteVault | null;
  offline: boolean;
}

export async function persistEncryptedVault(
  account: AccountRecord,
  blob: EncryptedBlob,
  pendingSync: boolean,
): Promise<AccountRecord> {
  const next: AccountRecord = {
    ...account,
    vault: blob,
    pendingSync,
    updatedAt: new Date().toISOString(),
  };
  await saveAccount(next);
  return next;
}

export async function encryptAndCache(
  account: AccountRecord,
  key: CryptoKey,
  vault: VaultData,
): Promise<AccountRecord> {
  const blob = await encryptVault(key, vault);
  return persistEncryptedVault(account, blob, true);
}

export async function pushVault(account: AccountRecord): Promise<SyncOutcome> {
  if (!account.sessionToken) {
    return { account, conflict: null, offline: true };
  }
  try {
    const remote = await putVault(account.sessionToken, {
      iv: account.vault.iv,
      ciphertext: account.vault.ciphertext,
      expectedRevision: account.revision,
    });
    const next: AccountRecord = {
      ...account,
      vault: { iv: remote.iv, ciphertext: remote.ciphertext },
      revision: remote.revision,
      updatedAt: remote.updatedAt,
      pendingSync: false,
      lastSyncedAt: new Date().toISOString(),
    };
    await saveAccount(next);
    return { account: next, conflict: null, offline: false };
  } catch (error) {
    if (isConflictError(error)) {
      const payload = error.payload as { vault?: RemoteVault };
      return {
        account,
        conflict: payload.vault ?? null,
        offline: false,
      };
    }
    if (error instanceof ApiError && error.status === 401) {
      throw error;
    }
    return { account, conflict: null, offline: true };
  }
}

export async function pullVault(account: AccountRecord): Promise<SyncOutcome> {
  if (!account.sessionToken) {
    return { account, conflict: null, offline: !navigator.onLine };
  }
  try {
    const remote = await fetchVault(account.sessionToken);
    if (account.pendingSync && remote.revision !== account.revision) {
      return { account, conflict: remote, offline: false };
    }
    if (!account.pendingSync && remote.revision !== account.revision) {
      const next: AccountRecord = {
        ...account,
        vault: { iv: remote.iv, ciphertext: remote.ciphertext },
        revision: remote.revision,
        updatedAt: remote.updatedAt,
        pendingSync: false,
        lastSyncedAt: new Date().toISOString(),
      };
      await saveAccount(next);
      return { account: next, conflict: null, offline: false };
    }
    const next = {
      ...account,
      lastSyncedAt: new Date().toISOString(),
    };
    await saveAccount(next);
    return { account: next, conflict: null, offline: false };
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) {
      throw error;
    }
    const cached = (await loadAccount(account.email)) ?? account;
    return { account: cached, conflict: null, offline: true };
  }
}

export async function syncAccount(account: AccountRecord): Promise<SyncOutcome> {
  if (account.pendingSync) {
    const pushed = await pushVault(account);
    if (pushed.conflict || pushed.offline) {
      return pushed;
    }
    return pushed;
  }
  return pullVault(account);
}

export async function resolveConflictKeepLocal(
  account: AccountRecord,
  remote: RemoteVault,
): Promise<SyncOutcome> {
  const next: AccountRecord = {
    ...account,
    revision: remote.revision,
    pendingSync: true,
  };
  await saveAccount(next);
  return pushVault(next);
}

export async function resolveConflictKeepRemote(
  account: AccountRecord,
  remote: RemoteVault,
): Promise<AccountRecord> {
  const next: AccountRecord = {
    ...account,
    vault: { iv: remote.iv, ciphertext: remote.ciphertext },
    revision: remote.revision,
    updatedAt: remote.updatedAt,
    pendingSync: false,
    lastSyncedAt: new Date().toISOString(),
  };
  await saveAccount(next);
  return next;
}
